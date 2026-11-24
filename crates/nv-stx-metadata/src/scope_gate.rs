//! S6.25 (F) D3 (SEAM-14 ruling of 9 November 2026; SEAM-03 INV-MD-02): the family gate of the two outbox-grant
//! purposes, [`ScopePurpose::OutboxScan`] and [`ScopePurpose::FeedDelivery`]. Every `GuardedTxn` implementor (CP-019's
//! `TikvTxn` and the in-memory doubles) builds one [`ScopeGate`] at `begin` and asks it before every typed get, range
//! read, put and delete, with the record's family and the encoded key. For every other purpose the gate admits
//! everything, so their behaviour is unchanged; under the two grant purposes it admits exactly the ruled set and
//! answers everything else `MD_SCOPE_VIOLATION`, before the store is asked.
//!
//! The ruled set, all in the grant's own namespace (the scope builds every key under it, so another namespace's rows
//! cannot be named: they answer as absent, INV-MD-02):
//! - `OutboxScan` (read-only): get and range-read OutboxEvent `0x70`; get OutboxConsumer `0x72`. No write of any
//!   family, the cursor included.
//! - `FeedDelivery` (one page, built after that page's revalidation): get and range-read `0x70`; get and
//!   compare-and-set `0x72` of the scope's OWN consumer ID only, forward only from the value this transaction read; get
//!   and put Job `0x82` and JobIdempotencyIndex `0x86`; get, range-read, put and delete JobQueueIndex `0x83` (a job's
//!   queue row moves with its state); get (read only) BucketRecord `0x03` and ObjectVersion `0x11`, which the event
//!   delivery reads for the bucket's name and the version's user metadata; get and range-read (read only)
//!   PluginBinding `0x80`, the event's bucket's binding head and rows, which decide whether the bucket's bindings
//!   observe the event (WP-D1-07 task 3 part 2). Any outbox write or delete (`0x70`, `0x71`), any write or delete of
//!   `0x03`, `0x11` or `0x80`, and every other family is refused, with one exception (S3.7 task 4a; SEAM-03, SEAM-14
//!   and SEAM-18 rulings of 18 November 2026): the job step that moves a job it read as non-terminal to succeeded,
//!   dead-letter or cancelled may insert ONE `audit.required` event of kind `ext.job.finished` (system actor
//!   `storage`, naming that same job) into partition 0, with partition 0's head read and moved by compare-and-set.
//!   The pairing is checked at commit ([`ScopeGate::marker`]); an event or head move without it is refused.
//!   PublicationMarker `0x16` is write-only and only as the commit's own standalone marker, in a transaction that also
//!   wrote an admitted row ([`ScopeGate::marker`]): no typed get, put or delete of `0x16`, no marker-only commit.
//!
//! Locking ahead, guards, fenced reads, `resolve` and read snapshots are refused under both purposes: neither feed uses
//! them, and none names a family the gate could check.
//!
//! (P9 9b-1; nv-stx5's SEAM-03 ruling Q1) [`ScopePurpose::ClusterBootstrap`] is restricted the same way: get and put
//! of the system-scope administrative ClusterBootstrap `0x2B` latch only, its key under the system administrative header
//! `01 20 00`; no scan, no delete, no other family or domain, no marker (its commit is self-marked: the latch records the
//! scope's CommitId), and the unchecked operations are refused.
//!
//! (S4.2-D; the SEAM-03 owner's widening for the XO's and nv-stx7's rulings of 18 November 2026) The same scope with
//! no latched tenant (the latch's own scope, which S4.2-D's system-root step T1s also runs under) reaches, under the
//! system header `01 20 00` only: the system root's Principal `0x04` and its LocalCredential `0x25` at the system home,
//! its PrincipalByLoginName `0x05` and the SystemRoot `0x2D` record (point get, insert-if-absent), and the ProductRealm
//! `0x03` row (point get only, never written here). It reaches no TenantRecord `0x01`, TenantNameIndex `0x02` or
//! tenant-header row; the tenant-rows scope (a latched tenant) never reaches `0x2D` or a system-home `0x04`/`0x25`.
//!
//! (S4.2 task 8a; SEAM-03 §3.3, CT-MD-61) [`ScopePurpose::MeteringReconcile`] is restricted too. A CP-023 usage
//! reconciliation scope may get and range-read only UsageCounterShard `0x61` and UsageReconciliation `0x63` of its
//! one namespace. It may not read any other family, ObjectVersion `0x11` and ObjectVersionOrder `0x19` included, by
//! key or by range. It may not write or delete anything and writes no marker, and the unchecked operations, `resolve`
//! and read snapshots are refused. Its one other read, `count_bucket_versions` (OD-MD-26), is a broker operation of
//! its own, not a `GuardedTxn` read through this gate.
//!
//! (KMS slice 2e (ii-a1); nv-stx5's SEAM-03 ruling of 13 November 2026, condition 5) [`ScopePurpose::NamespaceProfileAdmin`]
//! is restricted to its own namespace's NamespaceSecurityProfile `0xC0` rows: point gets, range reads (the reverse scan
//! for the highest version), and writes only as insert-if-absent (`put_if_revision` expecting absent). (KMS 2e (ii-a2);
//! XO ruling of 13 November 2026, SEAM-17 §3.6 "Storage") it also reaches the mutation's own idempotency record and T1
//! audit row, nothing more: the scope's own actor's Idempotency `0x0B` rows (get, insert-if-absent; a scope with no
//! actor reaches none), and outbox partition 0 as `emit` writes it (OutboxEvent `0x70` insert-if-absent, its
//! OutboxPartitionHead `0x71` get and compare-and-set). Every other family, actor or partition, every range read but
//! `0xC0`'s, every plain put (an overwrite), every delete and every marker is refused; its commit is self-marked.
//! (KMS 2e (ii-a2); nv-stx5's ruling B of 14 November 2026) it also makes the owner check's two administrative point
//! gets, each pinned to one exact key built from the verified scope: its own tenant's TenantRecord `0x01` and its own
//! actor's Principal `0x04` under that tenant. No other administrative family or key, no range read, no write.
//! (S4.7) It also gets and range-reads its own namespace's NamespaceRoleBinding `0x43` rows, read only, for a member's
//! `namespace.key-admin` grant; no write or delete of them. (S4.10b2-2) It also point-gets its own namespace's
//! SecurityDomainRegistration `0xC3` row by exact key (the selected default's security domain): no write, delete or
//! range read of `0xC3`, and no other namespace's.
//!
//! (S4.20 slice 1; SEAM-03 owner nv-stx5's ruling Q2) [`ScopePurpose::LbAdapter`], the scope of the LB adapter's one
//! write (`AppendMeterCheckpoint`, built only by `MetadataScope::for_lb_meter_append`), reaches outbox partition 0
//! (OutboxEvent `0x70` insert-if-absent, its OutboxPartitionHead `0x71` get and compare-and-set), its own producer's
//! Idempotency `0x0B` rows (get, insert-if-absent; another producer's are refused) and a point get of its namespace's
//! NsPolicy stripe 0 (that exact key; `emit` refuses a policy generation of 0). Every scan, delete, overwrite, marker,
//! other family, other partition, other stripe and unchecked operation is refused; its commit is self-marked.
//! (S4.21 task 5; SEAM-03 co-owner nv-stx's conditions (a)-(c) of 17 November 2026) The one delete it makes is the
//! retention bound's guarded point delete of one of its own producer's `0x0B` rows ([`ScopeGate::delete`]): the key
//! must be exactly a row this transaction point-read under the scope's own namespace and producer, whose stored body
//! names that producer and `METER_CHECKPOINT_OPERATION`, in a transaction that has already inserted another meter row
//! of the same producer. A delete of any other `0x0B` key (another producer's, another namespace's, a prefix, a row not
//! read, absent, of another operation or actor, or the row this transaction inserted) and every delete of another
//! family stay refused. The gate cannot see which checkpoint a key names: that the key is `(boot_epoch, seq − 1)` of
//! the request is CP-019 `meter_append::stage`'s derivation.
//!
//! (S4.18 B4; SEAM-03 owner nv-stx5) [`ScopePurpose::BackupPolicyAdmin`] has the same shape with other own rows: its
//! namespace's BackupPolicy `0xB0` rows of kind `0x01` only and its Destination `0x0E` rows, point gets and
//! insert-if-absent writes, no range read; never `0xC0`, never another `0xB0` kind (coverage and key-dependency rows are
//! the kernel's acceptance's alone).
//!
//! (q143 PR 3; SEAM-03 owners nv-stx and nv-stx5) [`ScopePurpose::BucketIntegrityAdmin`] has the same shape with other
//! own rows: its namespace's BucketRecord `0x03` rows by point get and rewritten only by a compare-and-set at the
//! revision read (never inserted, never a plain overwrite), and that namespace's bucket PolicyStripes `0x05` by put
//! (never a namespace stripe); no range read, no delete.
//!
//! (S4.10b2-1; SEAM-03 owner nv-stx's ruling of 22 November 2026, conditions 1-7) [`ScopePurpose::SecurityDomainRegistrationAdmin`]
//! (purpose 59) reaches its own namespace's SecurityDomainRegistration `0xC3` rows by exact key only (point get, and a
//! write as insert-if-absent), and outbox partition 0 (OutboxEvent `0x70` insert-if-absent, its OutboxPartitionHead
//! `0x71` get and compare-and-set) only once this transaction has inserted a `0xC3` row: the record's own T1 audit row.
//! (S4.10b2-1b, the route's SEAM-20 replay) It also reaches its own actor's Idempotency `0x0B` rows: point get, and an
//! insert only once this transaction has inserted the `0xC3` row.
//! Every range read, delete, overwrite, marker, other family, partition, namespace and unchecked operation is refused;
//! its commit is self-marked. No other purpose names `0xC3` at all.
//!
//! (S4.18 T2-1b; SEAM-03 owner nv-stx5) [`ScopePurpose::BackupTicket`], CP-019's backup ticket and acceptance: its
//! namespace's `0xB0` rows of kinds `0x01` (point get only), `0x03` BackupState, `0x04` Checkpoint, `0x0B`
//! BackupKeyDependency (which the acceptance alone writes, SEAM-24 INV-BAK-28; SEAM-03/SEAM-24 owner ruling of 17
//! November 2026), `0x0C` BackupCoverage and (S4.18 T5-1) `0x07` ExportRecord (point get; insert-if-absent or
//! compare-and-set, never a plain put), its
//! Destination `0x0E` rows (point get only), its actor's Idempotency `0x0B` rows and outbox partition 0 as the profile
//! update reaches them. No range read, no delete, no marker (self-marked), never any other `0xB0` kind.
//!
//! (S4.18 T4-1b; SEAM-03 owner nv-stx5's ruling R4) [`ScopePurpose::RestoreAdmin`], CP-019's restore create and abort,
//! has the ticket's shape with other kinds: its namespace's `0xB0` rows of kinds `0x06` RestoreRecord and `0x0D`
//! RestoreHead (point get; insert-if-absent or compare-and-set at the revision read, never a plain put) and of kinds
//! `0x01`, `0x03` and `0x04` (point get only), its Destination `0x0E` rows (point get only), its actor's Idempotency
//! `0x0B` rows and outbox partition 0. No range read, no delete, no marker (self-marked), never any other `0xB0` kind.
//! (S4.18 T4-3e, V7) It and `RestoreStage` also reach their own namespace's namespace-scope quota rows, `0x03 ‖
//! namespace_id` only: the kind-12 QuotaReservation `0x60` (point get, insert-if-absent or compare-and-set, delete, and
//! one range read bounded to that prefix) and the dimension `0x0004` shard 0 UsageCounterShard `0x61` (point get,
//! compare-and-set: never created or deleted here).
//!
//! (S4.18 T4-3a; ruling Q2 with nv-stx2's SEAM-03 conditions) [`ScopePurpose::RestoreStage`], CP-019's staging
//! transactions for ONE restore, has the ticket's shape narrowed to that restore: the `0xB0` kind `0x06` RestoreRecord
//! of its own restore and the kind `0x0D` RestoreHead of its namespace, each by its exact key (point get, compare-and-set
//! at the revision read), and outbox partition 0; and, through the raw staged path only ([`ScopeGate::staged_write`],
//! [`ScopeGate::staged_range`]), the NamespaceStaging `0x31` rows under its restore's own header `01 31 tenant namespace
//! restore` (insert, the one range of that header, delete). No other `0xB0` kind or restore, no idempotency record, no
//! marker (self-marked), no other `0x31` header; every other purpose is refused the raw staged path.
//!
//! (WP-D3-19 task 2, S4.19 slice (b)) [`ScopePurpose::LimitsAdmin`] is restricted to the LimitsConfig `0x09` documents
//! under its tenant's administrative header `01 20 01 tenant`: point gets of the grant's target document and, for a
//! namespace target, of its tenant's (the key codec builds no other), and a compare-and-set put of the target's only.
//! Either target makes the owner check's two exact administrative point gets (XO ruling of 14 November 2026: the
//! reads are owner-only too). A namespace target also reaches what the namespace profile update does: its own actor's
//! `0x0B` rows and outbox partition 0 as `emit` writes it, and (S4.19 slice (c)) reads its own BucketRecord `0x03`
//! rows (point get and range read) and their UsageCounterShard `0x61` rows (point get; (S4.19 PR-A) and range read,
//! every shard of a bucket) and (S4.19 metering-on follow-up) their UsageDelta `0x64` rows (range read only) for
//! `/usage`, and (S4.19 PR-A, owners[]) point gets of Principal `0x04` rows homed in its
//! own tenant (prefix `01 20 01 tenant 04` and one ID; never the system home or another tenant). No other scan, no
//! delete, plain
//! put, marker, other family or domain; the unchecked operations are refused; its commit is self-marked (the document
//! records the CommitId).
//!
//! (S3.9 slice 5; nv-stx5's SEAM-03 option (a) and nv-stx7's SEAM-14 condition 2 of 18 November 2026)
//! [`ScopePurpose::JobRequestAdmin`] (purpose 43) reaches only its own namespace: its actor's Idempotency `0x0B` rows
//! (point get, insert-if-absent) and outbox partition 0 (events inserted, the head moved by compare-and-set), and reads
//! (never writes) its namespace's PluginBinding `0x80` rows and DestinationGrant `0x44` rows for the 403. Its events
//! are `audit.required` or `job.requested` only. Under every other purpose, restricted or not, an OutboxEvent `0x70`
//! write of class `job.requested` is refused: the job request's scope is the class's only producer. (5b review HIGH,
//! nv-stx5's ruling of 19 November 2026) For the route's action check it also reads, never writes, the owner check's
//! two exact administrative rows (its tenant's `0x01`, its actor's `0x04`) and its own namespace's role bindings
//! `0x43` (point get, the one bounded range read): `NamespaceProfileAdmin`'s read set, nothing beyond it.
//!
//! (S3.9 slice 5b B2; nv-stx5's SEAM-03 ruling of 18 November 2026, purpose 45) [`ScopePurpose::JobRequestedMint`]
//! reads by exact point get only, every key pinned when the scope was built from the revalidated event: the event's own
//! OutboxEvent `0x70` row, its Job `0x82` row, the DestinationGrant `0x44` row it names (its key is the grant ID under
//! the scope's own namespace header), the requester's Principal `0x04` and its tenant's TenantRecord `0x01` (the owner
//! check's exact keys, the mechanism `LimitsAdmin` uses) and the Session `0x28` row of the requester's credential
//! (system scope). Its writes are the mint's audit alone: one `audit.required` event inserted in outbox partition 0 with
//! its head moved by compare-and-set, and the event's dedupe marker (Idempotency `0x0B`, insert-if-absent, the one
//! exact key derived from the event alone; it records the outcome). Every range read, delete, overwrite, marker, other family, key, class or
//! partition is refused; its commit is self-marked.
//!
//! (S4.2-B, WP-D3-02 task 5; SEAM-03 owner nv-stx5) A TENANT target's `LimitsAdmin` scope (Administrative, no namespace)
//! also reaches, under its own tenant's administrative header only: its own actor's AdminIdempotency `0x0B` rows (point
//! get, insert-if-absent); the T2 append's rows as `ScopePurpose::AdminAudit` reaches them (AuditEvent `0x20`
//! insert-if-absent, AuditHead `0x21` get and compare-and-set, the AuditBatch `0x22` range read bounded to one
//! partition), each key exact. For its role check (SEAM-21 INV-ADM-19, only a super administrator sets a tenant's
//! ceilings) it reads, under the System header only: its own actor's Principal `0x04` at the system home (that exact
//! key) and the System RoleBinding `0x06` rows (exact keys, and one range whose bounds are exactly the System `0x06`
//! header). A namespace target reaches none of these, and nothing of them is written but the three rows above.
//!
//! (S4.2-C; nv-stx7's SEAM-14 owner ruling of 18 November 2026, with the SEAM-03 owner's approval)
//! [`ScopePurpose::SystemRoleBindingAdmin`] (purpose 38: Administrative, no tenant, no namespace, an actor and a
//! subject named) reaches, under the System header `01 20 00` only and each by its exact key: its actor's and its
//! subject's Principal `0x04` at the system home (point get); the System RoleBinding `0x06` rows (point get, one range
//! whose bounds are exactly the System `0x06` header, insert-if-absent); the SystemFirstGrant `0x2C` marker (point get,
//! insert-if-absent); its own actor's AdminIdempotency `0x0B` rows (point get, insert-if-absent); the T2 append's rows as
//! `ScopePurpose::AdminAudit` reaches them (AuditEvent `0x20` insert-if-absent, AuditHead `0x21` get and
//! compare-and-set, the AuditBatch `0x22` range read bounded to one partition). No delete, overwrite, plain put, marker,
//! other family, tenant key or unchecked operation; its commit is self-marked (the binding records the CommitId).
//!
//! (S3.6 slice 1a, EN-D2-07) [`ScopePurpose::TenantCreate`] (purpose 51: Administrative, the NEW tenant the storage
//! kernel drew, no namespace, an actor, the new root as subject, self-marked) reaches, each by its exact key: under the
//! System header `01 20 00`, its actor's system-home Principal `0x04` (point get), the System RoleBinding `0x06` rows
//! (point get, one range whose bounds are exactly the System `0x06` header), the system TenantNameIndex `0x02` (point
//! get, insert-if-absent), its own actor's AdminIdempotency `0x0B` rows (point get, insert-if-absent) and the T2 append's
//! rows as `ScopePurpose::AdminAudit` reaches them; under the new tenant's header, its TenantRecord `0x01` and its root's
//! Principal `0x04` (point get, insert-if-absent). No delete, overwrite, plain put, marker, other tenant, principal or
//! family; the system rows are stamped all-zero ([`system_owned`]).
//!
//! (S1.18 cluster session verifier, step 3; nv-stx5's SEAM-03 ruling of 13 November 2026, conditions 1-4)
//! [`ScopePurpose::ClusterSessionRead`] is read-only and exact: point gets of the administrative CredentialHashIndex
//! `0x29` (system scope, credential kind 1, one SHA-256 digest), Session `0x28` (system scope, one session ID) and
//! Principal `0x04` (system or a tenant's administrative scope, one principal ID) rows, each key exactly that tuple
//! with no trailing byte. Every range read, put, delete, marker and unchecked operation, every other family, and every
//! namespace, staging, infrastructure or deployment key is refused. The gate checks each key alone: the order of the
//! three reads (`0x29`, then the `0x28` it names, then the `0x04` that row names) and the `0x04` read's home scope are
//! enforced by CP-019's `cluster_session::resolve`, which takes the home scope only from the `0x28` row, never from
//! the caller.
//!
//! (S4.21 `internal.auz.evaluate`; nv-stx5's SEAM-03 ruling of 14 November 2026, items 2-5)
//! [`ScopePurpose::NamespaceAuthzRead`] is read-only: point gets and range reads of its own namespace's
//! NamespaceRoleBinding `0x43` rows (CP-019's reader bounds the one range read at 256 rows and filters by subject inside
//! the broker), a point get of its own namespace's NsPolicy stripe 0 (that exact key), and point gets of its subject's
//! Principal `0x04` row under the scope's tenant or the system home (those two exact keys), and (S3.6 slice 1b) a point
//! get of its own namespace's infrastructure NamespaceOwnership `0x02` row (that exact `(tenant, namespace)` key: the
//! namespace-authority lookup). Every write, delete, marker and unchecked operation, every other family, stripe,
//! principal or home, and every other namespace, staging, infrastructure or administrative key is refused.
//!
//! (S3.6 slice 1b, EN-D2-07) [`ScopePurpose::NamespaceCreate`] (purpose 52: namespace domain, the path's tenant and the
//! NEW namespace the storage kernel drew, an actor, self-marked) reaches, each by its exact key: under the System header
//! `01 20 00`, its actor's system-home Principal `0x04` (point get), the System RoleBinding `0x06` rows (point get, one
//! range whose bounds are exactly the System `0x06` header), its own actor's AdminIdempotency `0x0B` rows (point get,
//! insert-if-absent) and the T2 append's rows as `ScopePurpose::AdminAudit` reaches them; the tenant's TenantRecord
//! `0x01` (point get) and one of its NamespaceNameIndex `0x2E` rows (point get, insert-if-absent) under the tenant's
//! header; the infrastructure NamespaceOwnership `0x02` row of its exact pair; and its new namespace's NamespaceFence
//! `0x0F`, NamespaceSecurityProfile `0xC0` version 1 and namespace PolicyStripe `0x05` rows (point get,
//! insert-if-absent), and (S2.x-M) a principal mirror row of its new namespace at stripe 0 (point get,
//! insert-if-absent; CP-019 writes only the tenant root's, named by the TenantRecord it reads). No delete, overwrite,
//! plain put, marker, range read of its own rows, other tenant, namespace, principal, bucket stripe, profile version or
//! family.
//!
//! (S5.8 slice 1; nv-stx5's SEAM-03 ruling of 15 November 2026, item 3) [`ScopePurpose::IngressGroups`] is read-only
//! and exact: point gets of infrastructure IngressGroup `0x0B` rows, each key exactly `<infrastructure> 0B ‖ group_id`
//! with no trailing byte. Every range read, put, delete, marker and unchecked operation, every other family and every
//! other domain is refused.
//!
//! (S5.8 slice 1; nv-stx5's SEAM-03 ruling of 15 November 2026, item 4) [`ScopePurpose::RoleBindingRead`] is read-only
//! and System-scoped: point gets of the System administrative RoleBinding `0x06` rows (each key exactly `01 20 00 06 ‖
//! binding_id`), the one typed range read of those rows (its bounds are the System `0x06` header, built by
//! `ScopedRange::bounds` under this scope only, paged by `after` and bounded by the scan limit), and the point get of
//! its subject's Principal `0x04` row at the system home (that exact key). A tenant's `0x06` row, any other `0x04` row
//! or home, every write, delete, marker and unchecked operation, every other family and every namespace, staging or
//! infrastructure key is refused. Which bindings are `Active` is the reader's question, not the gate's.
//!
//! (S6.23 MAJOR-B, H2 ruled (A); nv-stx5's yes of 18 November 2026, item 2) [`ScopePurpose::HeldKeyMarker`], a
//! returning node's marker write before its rejoin, admits ONLY puts of its own namespace's HeldKeyMarker `0x1D` rows:
//! every get, range read, delete, marker, other family, other domain and unchecked operation is refused. Its commit is
//! self-marked. CP-019's writer checks each marker's node and instance and lets that write set alone through the
//! membership fence.
//!
//! (S1.18 cluster session issuer; nv-stx5's SEAM-03 rulings Q2 and Q3 of 13 November 2026) Two more purposes, each
//! exact ([`exact_account_key`]): [`ScopePurpose::ClusterAccountLookup`] admits point gets of ProductRealm `0x03` and
//! PrincipalByLoginName `0x05` (system scope) and Principal `0x04` and LocalCredential `0x25` (any administrative
//! scope) only; [`ScopePurpose::ClusterSessionIssue`] admits point reads of `0x25` and `0x04` (CP-019 takes them for
//! update; the gate cannot tell a locking read from a plain one) and insert-if-absent writes of Session `0x28` and
//! CredentialHashIndex `0x29` (system scope) only, so an existing `0x29` refuses the commit rather than being
//! overwritten. Under both, every range read, delete, other family, namespace key, marker and unchecked operation is
//! refused. The issue's commit is self-marked with its scope's CommitId (a standalone `0x16` is keyed under a namespace
//! header, which these administrative system scopes do not have).
//!
//! (S4.21 cluster logout; the SEAM-03 co-owner nv-stx5's conditions of 16 November 2026) [`ScopePurpose::ClusterSessionRevoke`]
//! admits a point get of CredentialHashIndex `0x29`, a point get of Session `0x28` (CP-019 takes it for update) and a
//! write of `0x28` that is exactly a compare-and-set, at the revision this transaction read, of that row from Active
//! to Revoked with reason Logout (1), every other field unchanged ([`ScopeGate::put`]): field 24 `commit_id` stays the
//! issue's. Each key is exact (system scope, as under `ClusterSessionRead`). Every insert, plain put, other state or
//! reason, `0x29` write, delete, range read, other family, marker and unchecked operation is refused. Its commit is
//! self-marked (the dispatch's CommitId), which the row never records.
//!
//! (S1.18 (C) slice 1; SEAM-03 owner nv-stx5's yes of 14 November 2026, code first under the pilot) The two T2
//! purposes reach only the Administrative audit families of their own Administrative scope (a tenant's, or the
//! system's; neither reaches the other's rows, because the gate's header is the scope's own):
//! - [`ScopePurpose::AdminAudit`] (the append, in a mutator's transaction): AuditEvent `0x20` insert-if-absent only
//!   (`put_if_revision` expecting absent; a present row is a refusal at commit, never an overwrite), AuditHead `0x21`
//!   get, get for update and put, and AuditBatch `0x22` range read only (the reverse read of the newest batch). No
//!   `0x22` write, no delete.
//! - [`ScopePurpose::AdminAuditSeal`] (the sealer): AuditEvent `0x20` range read, AuditBatch `0x22` get, get for update
//!   and insert-if-absent. No `0x21` access at all, no delete.
//!
//! Every point key must be exactly one row of the family under the scope's header (the tuple and nothing after it), and
//! every range read must lie inside one partition of the family under that header ([`ScopeGate::scan_range`]): an
//! unbounded or foreign-prefix range is refused before the store sees it. Every other family and domain, every marker
//! (both scopes are self-marked) and the unchecked operations are refused.
//!
//! (B5-18 M1, design S1; SEAM-03 owner nv-stx5's yes of 17 November 2026 and its conditions; SEAM-14 owner nv-stx7's
//! condition 3) [`ScopePurpose::NamespaceAuditSeal`], the namespace T1 sealer's scope, reaches exactly what today's
//! seal transaction (`nv-stx-storage` `exec/audit_sealer.rs`, `queue_seal`) asks of the store, in its own namespace:
//! - the T1 source rows, OutboxEvent `0x70`: range read only (`outbox_after`), inside ONE partition under the scope's
//!   own namespace header, by the same [`ScopeGate::scan_range`] rule as `AdminAuditSeal`;
//! - the sealer's cursor, OutboxConsumer `0x72` of consumer [`AUDIT_SEALER_CONSUMER`] only: get (and get for update),
//!   and a write only as a compare-and-set at the revision this transaction read, forward of the value it read (the
//!   owner's AuditStreamHead rule, applied to the family the cursor lives in);
//! - AuditBatch `0x90` of stream T1: a range read inside one `(T1, partition)` (`last_audit_batch`) and
//!   insert-if-absent of one exact batch key; never an overwrite.
//!
//! Decision on AuditStreamHead `0x91` (settled before the code; SEAM-03 co-owner nv-stx's condition 3): the sealer's
//! cursor lives in OutboxConsumer `0x72`, not in `0x91`, and the seal transaction neither reads nor writes `0x91`, so
//! the purpose does not reach `0x91` at all (no get, no put; the owners' ceiling was get only). Ownership in the value
//! (co-owner condition 1): this gate sees keys only; every row the purpose reads (each T1 `0x70` row of `outbox_after`,
//! the `0x90` row of `last_audit_batch`, each `0x72` point read) passes CP-019's decode site (`decode` →
//! `decode_record` → `decode_value`), which refuses a value whose owner stamp differs from the key's tenant and
//! namespace (`MD_OWNERSHIP_MISMATCH`), failing the whole read, never skipping the row. The page limit per call
//! (co-owner condition 2) is CP-019's: `outbox_after` refuses a limit of 0 or above `MAX_OUTBOX_READ` (256), and
//! `last_audit_batch` reads one row. The commit is self-marked with the scope's CommitId, so no PublicationMarker `0x16` (no bucket) is written.
//! Every other family, every delete, another namespace's key, an unbounded or cross-partition range, a typed `scan`,
//! and the unchecked operations are refused. The purpose and the operation are paired both ways at [`ScopeGate::new`]:
//! the purpose opens only for an [`OP_AUDIT_SEAL`] scope, and an [`OP_AUDIT_SEAL`] scope opens no other purpose.
//!
//! (S4.19, WP-D3-19 task 3; nv-stx5's SEAM-03 C2 rules) [`ScopePurpose::BudgetGrantAdmin`] reaches its tenant's
//! infrastructure BudgetGrant `0x0A` rows (its own grant and the tenant envelope by exact key; the tenant prefix by one
//! bounded range read), the infrastructure audit partition 0 (`0x12` insert-if-absent, `0x13` get and
//! insert-if-absent or compare-and-set) and three exact administrative point gets; the pins are in `budget`. A
//! namespace target's [`ScopePurpose::LimitsAdmin`] also installs an accepted grant: GrantInstance `0x62` get and
//! insert-if-absent or compare-and-set, and its OWN namespace's UsageCounterShard `0x61` rows (`scope_kind` `0x03`) by
//! get and insert-if-absent or compare-and-set; a bucket shard (`0x04`) stays read-only and another namespace's shard
//! is refused.
//!
//! (S4.32 S6r; SEAM-03 owner nv-stx-6e's yes of 22 November 2026, purpose 57, P1-P2) [`ScopePurpose::ProtectionCensus`]
//! is narrower still: point gets and range reads of its own namespace's RecordDirectory `0x22` rows (plain and in their
//! ObjectGroup `0xE7` form) through a read snapshot, and nothing else: no StagingLease range, no pin check, no `0x26` or
//! `0x2B`, no write, delete or marker.
//!
//! (S4.32 S6r PR C; XO ruling option 1 of 22 November 2026, purpose 58) [`ScopePurpose::ProtectionAudit`] writes one
//! thing: ONE OutboxEvent `0x70` insert into its own namespace's partition 0, which must be an `audit.required` event
//! of kind `top.protection.rows_lost` by the system actor `storage`, beside partition 0's head as `emit` reads it and
//! moves it by compare-and-set (once). No other read, range read, write, delete, family, partition or marker (its
//! commit is self-marked), and no second event. (nv-stx-6e's L1) The event's action is 155 or 156, the head moves from
//! the value this transaction read by exactly one order, and [`ScopeGate::at_commit`] refuses a commit that did not
//! write both.
//!
//! (S4.3 PR-C slice C1; SEAM-03 owner nv-stx5's ruling R-S43C1 of 16 November 2026) [`ScopePurpose::RetireCensus`] is
//! read-only: point gets and range reads of its own namespace's RecordDirectory `0x22` (plain and in its ObjectGroup
//! `0xE7` form), StagingLease `0x24` and SupersedingEnvelope `0x26` rows. Every write, delete, marker and unchecked
//! operation, every other family and every other domain is refused. It is the one restricted purpose a read snapshot
//! serves (`authority::snapshot_scope`); the snapshot's reads check this same table (`authority::snapshot_key`,
//! `snapshot_range`, and the census pages' `directory_census_range` and `staging_lease_range`).
//!
//! (S4.18 T5-1b; SEAM-03 owner nv-stx's OK, C1-C3; SEAM-14 owner nv-stx7's C3) An export-read scope (operation
//! [`OP_EXPORT_READ`]) is read-only by enforcement: [`ScopeGate::new`] opens it only under `ObjectIo` (the GET engine's
//! purpose, never maintenance or any other) and only as one namespace's data scope (tenant and namespace set, the
//! namespace domain); [`ScopeGate::admit_txn`] admits only a read-only transaction under it (optimistic, no mutation,
//! no write bytes); and every put, insert-if-absent, compare-and-set, delete, outbox append, idempotency write, marker
//! and unchecked operation under it is refused, whatever the purpose's table admits. Its reads are `ObjectIo`'s.
//!
//! (S4.20 P1b-1; SEAM-03 owner nv-stx5's ruling B1-B5 of 18 November 2026) [`ScopePurpose::ProviderOwnedRecords`]
//! (47), one forwarded provider dispatch's commit, reaches two sets and nothing else:
//! - administrative rows of the families its scope's table row lists (`MetadataScope::owned_families`), written only:
//!   each key exactly one row under the scope's own tenant header whose `namespace_id` is the scope's own namespace
//!   (S4.20 P3 prerequisite: of a tenant-scope family naming no namespace, one row under the own tenant header; of a
//!   system-scope family, one row under the system header `01 20 00`), by insert-if-absent or compare-and-set at a
//!   revision; a plain put, a delete, a point get and a range read of them are refused (B2, B5);
//! - its own namespace's OutboxConsumer `0x72` rows of the scope's OWN consumer (get, and compare-and-set forward only
//!   from the value this transaction read, as `FeedDelivery`), and OutboxPartitionHead `0x71` rows by point get only.
//!
//! Its commit is self-marked (no `0x16`); locking ahead, guards, fenced reads, `resolve` and read snapshots are
//! refused.
//!
//! (S4.20 P4a) A ROUTE scope (one naming the dispatch's actor) also point-reads exactly the administrative rows it may
//! write (never a tick's scope, never a range), so storage judges each billing transition from the stored row in the
//! same transaction; it writes BillingDocument `0x1E` rows only by insert-if-absent and only of `doc_kind` 2 (a credit
//! note) or 3 (a payment record), under its own tenant header ((S4.20 P4b1) the key `doc_kind ‖ invoice_id ‖ doc_id`,
//! validated whole by the registry), and InvoiceInputPage `0x1D` rows by insert-if-absent only ((S4.20 P5a c3) a TICK
//! scope, no actor, writes one kind of `0x1E` row: an intake-made reconciliation, doc_kind 4, by insert-if-absent only,
//! keyed `4 ‖ namespace_id ‖ reconciliation_id` with its own namespace); and (nv-stx5's L1 on
//! #4059) its T1 emit is held as the
//! ProtectionAudit arm's: one `audit.required` event on partition 0 at the order the head this transaction read gives
//! next, the head moved once by compare-and-set at the revision read by exactly one order, and
//! [`ScopeGate::at_commit`] refuses a commit that wrote one without the other.
//!
//! (S4.20 P1b-3a; SEAM-03 owner nv-stx5's YES of 19 November 2026, C1-C6) [`ScopePurpose::ProviderOwnedRead`] (50),
//! one forwarded provider dispatch's read, reaches the administrative rows of the families its scope's (provider,
//! origin) row lists, under the scope's own tenant header, and nothing else: a point get of exactly one row whose
//! `namespace_id` is the scope's own, and a range read inside `[P, strinc(P))`, `P = header ‖ family ‖ lead`, the lead
//! running through the family's `namespace_id`, the scope's own, and not empty (S4.20 P3 prerequisite: a tenant-scope
//! family's point get under the own tenant header and range inside its own `header ‖ family`; a system-scope family's
//! point get only, under the system header). Every write, delete, marker and
//! unchecked operation, every unbounded range read and every other domain is refused.
//!
//! (S4.20 P1b-2a; SEAM-03 owner nv-stx5's R1 of 19 November 2026) [`ScopePurpose::OutboxConsumerRegister`] (49), the
//! product start's registration of one statically pinned consumer in one assigned namespace, reaches its own
//! namespace's OutboxConsumer `0x72` rows of the scope's OWN consumer only: a point get, and an insert-if-absent of a
//! fresh row whose value names that consumer at `acked_order` 0. A plain put, a compare-and-set (an overwrite or a
//! cursor advance), another consumer's row, a delete, a range read and every other family are refused. Its commit is
//! self-marked (no `0x16`).
//!
//! (S85; SEAM-03 owner nv-stx5's ruling of 19 November 2026) [`ScopePurpose::BindingState`] serves one plugin binding's
//! private state call: its own binding's BindingState `0x85` rows (`header ‖ 0x85 ‖ binding_id ‖ …`) by point get and
//! by a write that is insert-if-absent or a compare-and-set at a revision (no plain put, no range read, no delete), and
//! its own binding's PluginBinding `0x80` rows in its bucket (`header ‖ 0x80 ‖ bucket_id ‖ binding_id ‖ …`) by point get
//! and by a range read that starts at that binding and ends inside the bucket's prefix, for the Active check. Every
//! other family, binding, bucket and namespace, every marker (the scope is self-marked), the unchecked operations and
//! any call past the scope's deadline are refused.
//!
//! (S4.19 T1 slice 3; SEAM-03 owner nv-stx5's yes of 18 November 2026, purpose 42, C1-C5)
//! [`ScopePurpose::TenantInventoryRead`] is read-only IN THE GATE and confined to its own tenant's Administrative
//! header `01 20 01 ‖ tenant` (built from the verified scope): a point get of exactly its tenant's TenantRecord `0x01`
//! key; point gets of Principal `0x04` rows homed in that tenant, each exactly `header ‖ 0x04 ‖ principal_id` (the
//! owner check's actor row is one of them); and range reads of `0x04` whose start lies under `header ‖ 0x04`, whose end
//! is at most `strinc` of it and which are not empty. No put, delete or audit/T2 family; never LocalCredential `0x25`,
//! the PrincipalByLoginName `0x05` index, a system-home principal (`01 20 00`) or another tenant's row; a tenantless
//! scope opens no transaction; no marker, no unchecked operation.
//!
//! (S4.19 T1 slice 5; SEAM-03 owner nv-stx5, purpose 44) [`ScopePurpose::SystemInventoryRead`] is read-only IN THE GATE
//! and confined to the SYSTEM administrative header `01 20 00`: range reads of TenantNameIndex `0x02` whose start lies
//! under `01 20 00 02`, whose end is at most `strinc` of it and which are not empty, and point gets of TenantRecord
//! `0x01` rows, each exactly one tenant's `01 20 01 ‖ tenant ‖ 01` key and nothing after it. No put, delete or
//! audit/T2 family; no `0x02` point read, no `0x01` range read, never a Principal `0x04` (tenant- or system-homed) or
//! any other family; a scope carrying a tenant or a namespace opens no transaction; no marker, no unchecked operation.
//!
//! (S3.6 slice 2; SEAM-03 owner nv-stx's ruling Q3 of 20 November 2026) [`ScopePurpose::PrincipalAdmin`] stays
//! unrestricted but for ONE arm: its own namespace's NamespaceFence `0x0F` row is reached only by an exact point get
//! (the scope's namespace header and the family byte), the read the grant-built scope of `POST
//! /v1/tenants/{tenant_id}/users` makes to refuse a namespace that is not its tenant's or not Active; every range read,
//! write and delete of `0x0F` under the purpose is refused. The S3 CreatePrincipal context, which never touches `0x0F`,
//! passes every other family exactly as before. (The M2 re-check, nv-stx's ruling) Two more arms under the purpose: the
//! administrative Principal `0x04` and RoleBinding `0x06` families are reached only by an exact point get of the two
//! keys a grant-built scope's System allow names (its actor's system-home `0x04`, the deciding System `0x06`), which
//! CP-019 re-reads in the write's transaction; no range read, write or delete of either, and the S3 CreatePrincipal
//! context (no allow) reaches neither. (nv-stx's M1 ruling (iii)) A fourth: every other administrative family under the
//! purpose is refused but the AdminIdempotency `0x0B` keys of a grant-built scope's own actor under its own tenant's
//! administrative header, by point get and insert-if-absent put only (no range read, overwrite or delete, never another
//! tenant's or actor's); the S3 CreatePrincipal context reaches no administrative `0x0B`.
//!
//! (S3.6 slice 3; SEAM-03 owner nv-stx's rulings Q1, Q2 and Q2' of 20 November 2026) A fifth `PrincipalAdmin` arm, for
//! the grant-built add-credential scope of `POST /v1/tenants/{tenant_id}/users/{user_id}/s3-credentials` only
//! ([`MetadataScope::for_tenant_user_s3_credential_create`]): it closes the namespace domain the purpose otherwise
//! leaves open. Exactly one PolicyStripe `0x05` key, the grant principal's mirror at stripe 0, by point get; the
//! S3Credential `0x08` and S3CredentialById `0x45` rows by point get and insert-if-absent put only; the outbox head and
//! event its audit `emit` writes; its own fence's point get. No range read (so no `0x08` scan), no other principal's
//! mirror or stripe, no mirror write, no delete, no other family, and no untyped operation. The administrative domain
//! keeps the three arms above, unchanged; the user create's and the S3 CreatePrincipal's scopes are untouched.
//! (S2.x-M2, XO order of 22 November 2026: the tenant root's mirror backfill for namespaces created before S2.x-M) Two
//! exceptions under that scope only: a point get of its own tenant's TenantRecord `0x01` (exactly `01 20 01 ‖ tenant ‖
//! 01`), and ONE insert-if-absent of its grant principal's mirror key, admitted only after this transaction read that
//! mirror absent and read the TenantRecord naming the grant principal as the root of an Active tenant, its value
//! exactly the row a namespace create writes (generation 1, `LocalUser`, home the scope's tenant, `Active`). Never an
//! overwrite, a compare-and-set, a second insert, another principal's row or any other value; a gate without both
//! reads admits no mirror write at all.
//!
//! (S3.6 slice 4; SEAM-03 owner nv-stx's rulings 14a Q1-Q3 of 20 November 2026) A sixth `PrincipalAdmin` arm, for the
//! grant-built revoke-credential scope of `POST .../users/{user_id}/s3-credentials/{credential_id}/revoke` only
//! ([`MetadataScope::for_tenant_user_s3_credential_revoke`]): it closes the namespace domain to exactly three point
//! reads besides its own fence's, each keyed from the grant: the S3CredentialById `0x45` at (t, ns, credential_id); the
//! S3Credential `0x08` at the access key ID that `0x45` named (learned from that read, [`ScopeGate::read`]; refused
//! before it, and never any other `0x08`); the principal's mirror at stripe 0. Its writes are one compare-and-set of
//! that `0x08` (never an insert, a blind put or a second put), plus (nv-stx's ruling 14d A1, SEAM-03 §3.6.11 R18) one
//! compare-and-set re-put of the grant credential's `0x45` whose body is byte for byte the body read (only the
//! codec-moved header fields differ), and the outbox head and event its audit `emit` writes. No range read, no other
//! `0x45` write, no mirror write, no delete, no marker (the commit is self-marked), no other family, never a `0x45` of
//! another credential or namespace. The administrative domain keeps the three arms above, unchanged.
//!
//! (S3.6 MAJOR, tenancy; SEAM-03 co-owner nv-stx5) One exception to the allow arm's "no write of `0x04`", for the
//! grant-built create-user scope of `POST /v1/tenants/{tenant_id}/users` only
//! ([`MetadataScope::tenant_user_created_principal`], the principal its kernel grant names): ONE insert-if-absent of
//! that principal's Principal `0x04`, its key exactly `01 20 01 ‖ scope tenant ‖ 04 ‖ principal` (built by the codec
//! from the verified scope), its body byte for byte the new local user's row
//! ([`crate::records::tenant_create::local_user_principal`]: `LocalUser`, `Active`, `state_generation` 1), so
//! `namespaces.role_bindings.create` and the S4.19 T3 user limits find the user they name. Never a plain put, a
//! replace, a compare-and-set, a delete, a second insert, another principal's or another home's row, any other value,
//! or the PrincipalByLoginName `0x05` index (the route carries no login name); the add-credential, revoke and S3
//! CreatePrincipal scopes (no created principal) gain nothing, and no other purpose changes.

use nv_stx_errors::{NvStxError, md};

use crate::admin_audit::{
    FAMILY_ADMIN_AUDIT_BATCH, FAMILY_ADMIN_AUDIT_EVENT, FAMILY_ADMIN_AUDIT_HEAD, admin_scope_of,
    is_admin_audit, is_system_role_binding_admin, is_tenant_limits_admin,
    is_tenant_user_limits_admin,
};
// One name per `use`, so that two changes importing a new name touch different lines.
use crate::admin_audit::created_namespace;
use crate::admin_audit::created_tenant;
use crate::authority::BACKUP_KIND_CHECKPOINT;
use crate::authority::BACKUP_KIND_COVERAGE;
use crate::authority::BACKUP_KIND_EXPORT;
use crate::authority::BACKUP_KIND_IMPORT;
use crate::authority::BACKUP_KIND_KEY_DEPENDENCY;
use crate::authority::BACKUP_KIND_POLICY;
use crate::authority::BACKUP_KIND_RESTORE;
use crate::authority::BACKUP_KIND_RESTORE_HEAD;
use crate::authority::BACKUP_KIND_STATE;
use crate::authority::BucketRecordKey;
use crate::authority::ClusterSessionKey;
use crate::authority::DestinationGrantKey;
use crate::authority::FAMILY_ADMIN_IDEMPOTENCY;
use crate::authority::FAMILY_AUDIT_BATCH;
use crate::authority::FAMILY_BACKUP_RECORD;
use crate::authority::FAMILY_BINDING_STATE;
use crate::authority::FAMILY_BUCKET_ENCRYPTION_PROFILE;
use crate::authority::FAMILY_BUCKET_NAME_CATALOG;
use crate::authority::FAMILY_BUCKET_RECORD;
use crate::authority::FAMILY_BUDGET_GRANT;
use crate::authority::FAMILY_CLUSTER_BOOTSTRAP;
use crate::authority::FAMILY_CREDENTIAL_HASH_INDEX;
use crate::authority::FAMILY_CREDENTIAL_RESET;
use crate::authority::FAMILY_DESTINATION;
use crate::authority::FAMILY_DESTINATION_GRANT;
use crate::authority::FAMILY_GRANT_INSTANCE;
use crate::authority::FAMILY_HELD_KEY_MARKER;
use crate::authority::FAMILY_IDEMPOTENCY;
use crate::authority::FAMILY_JOB;
use crate::authority::FAMILY_JOB_IDEMPOTENCY_INDEX;
use crate::authority::FAMILY_JOB_QUEUE_INDEX;
use crate::authority::FAMILY_LIMITS_CONFIG;
use crate::authority::FAMILY_LOCAL_CREDENTIAL;
use crate::authority::FAMILY_NAMESPACE_FENCE;
use crate::authority::FAMILY_NAMESPACE_NAME_INDEX;
use crate::authority::FAMILY_NAMESPACE_OWNERSHIP;
use crate::authority::FAMILY_NAMESPACE_SECURITY_PROFILE;
use crate::authority::FAMILY_OBJECT_VERSION;
use crate::authority::FAMILY_OUTBOX_CONSUMER;
use crate::authority::FAMILY_OUTBOX_EVENT;
use crate::authority::FAMILY_OUTBOX_PARTITION_HEAD;
use crate::authority::FAMILY_PLUGIN_BINDING;
use crate::authority::FAMILY_POLICY_STRIPE;
use crate::authority::FAMILY_PRINCIPAL;
use crate::authority::FAMILY_PRINCIPAL_BY_LOGIN_NAME;
use crate::authority::FAMILY_PRODUCT_REALM;
use crate::authority::FAMILY_PUBLICATION_MARKER;
use crate::authority::FAMILY_QUOTA_RESERVATION;
use crate::authority::FAMILY_RECORD_DIRECTORY;
use crate::authority::FAMILY_RECORD_OWNER;
use crate::authority::FAMILY_S3_CREDENTIAL;
use crate::authority::FAMILY_S3_CREDENTIAL_BY_ID;
use crate::authority::FAMILY_SECURITY_DOMAIN_REGISTRATION;
use crate::authority::FAMILY_SESSION;
use crate::authority::FAMILY_STAGING_LEASE;
use crate::authority::FAMILY_SUPERSEDING_ENVELOPE;
use crate::authority::FAMILY_SYSTEM_FIRST_GRANT;
use crate::authority::FAMILY_SYSTEM_ROOT;
use crate::authority::FAMILY_TENANT_INSTALLATION;
use crate::authority::FAMILY_TENANT_NAME_INDEX;
use crate::authority::FAMILY_TENANT_RECORD;
use crate::authority::FAMILY_USAGE_COUNTER_SHARD;
use crate::authority::FAMILY_USAGE_DELTA;
use crate::authority::FAMILY_USAGE_RECONCILIATION;
use crate::authority::JobKey;
use crate::authority::LimitsConfigKey;
use crate::authority::MarkerPut;
use crate::authority::MdError;
use crate::authority::MetadataScope;
use crate::authority::NamespaceFenceKey;
use crate::authority::NamespaceKey;
use crate::authority::NamespaceOwnershipKey;
use crate::authority::NamespaceSecurityProfileKey;
use crate::authority::OP_AUDIT_SEAL;
use crate::authority::OP_CREATE_BUCKET;
use crate::authority::OP_EXPORT_READ;
use crate::authority::OP_PARITY_SCRUB;
use crate::authority::OP_SCRUB_OPEN;
use crate::authority::OUTBOX_PARTITIONS;
use crate::authority::OutboxConsumerKey;
use crate::authority::PolicyStripeKey;
use crate::authority::PrincipalKey;
use crate::authority::PrincipalMirrorKey;
use crate::authority::PublicationMarkerKey;
use crate::authority::Record;
use crate::authority::RecordKey;
use crate::authority::S3CredentialByIdKey;
use crate::authority::S3CredentialKey;
use crate::authority::STRIPE_SCOPE_BUCKET;
use crate::authority::STRIPE_SCOPE_NAMESPACE;
use crate::authority::STRIPES;
use crate::authority::ScopePurpose;
use crate::authority::StripeScope;
use crate::authority::SystemFirstGrantKey;
use crate::authority::TenantRecordKey;
use crate::authority::UsageCounterShardKey;
use crate::authority::Versioned;
use crate::authority::job_mint_marker_key;
use crate::key::{AdminScope, DomainClass, KeyRange, ScopeHeader, read_header};
use crate::outbox::EventClass;
use crate::records::cluster_session::{
    ClusterSessionRecord, KIND_ACCESS_TOKEN, REVOKE_LOGOUT, STATE_ACTIVE, STATE_REVOKED,
};
use crate::records::credential::{CredentialState, S3CredentialBody};
use crate::records::idempotency::IdempotencyRecord;
use crate::records::idempotency::METER_CHECKPOINT_OPERATION;
use crate::records::infra_audit::{
    FAMILY_INFRA_AUDIT_BATCH, FAMILY_INFRA_AUDIT_EVENT, FAMILY_INFRA_AUDIT_HEAD,
};
use crate::records::ingress_group::FAMILY_INGRESS_GROUP;
use crate::records::job::{Job, JobState};
use crate::records::limits_changed::LimitsChanged;
use crate::records::outbox::{
    OutboxConsumer, OutboxEvent, OutboxPartitionHead, class_of, event_type,
};
use crate::records::policy_state::S3CredentialById;
use crate::records::policy_state::{BucketNameEntry, BucketRecord, BucketState};
use crate::records::role_binding::{
    FAMILY_NAMESPACE_ROLE_BINDING, FAMILY_ROLE_BINDING, NamespaceRoleBinding, RoleBindingState,
};

/// (B5-18 M1) The SEAM-03 §3.12 mandatory consumer of the T1 sealer: the only OutboxConsumer `0x72` rows a
/// [`ScopePurpose::NamespaceAuditSeal`] scope reaches.
pub const AUDIT_SEALER_CONSUMER: &str = "audit-sealer";

/// (B5-18 M1) SEAM-18 `stream_kind` T1 as the AuditBatch `0x90` key's `u8`: the only stream a
/// [`ScopePurpose::NamespaceAuditSeal`] scope reads or writes batches of.
const STREAM_T1: u8 = 1;

/// (S4.32 S6r, P8) SEAM-03 §3.4.4 StripeDescriptor `0x25` (`authority::FAMILY_STRIPE_DESCRIPTOR`, which exists only
/// under `ec-provisional`): the one family a `ProtectionCensus` scope point-gets besides `0x22`. The gate names the
/// family in every build; only an `ec-provisional` build has a record type to read it with.
const STRIPE_DESCRIPTOR_FAMILY: u8 = 0x25;

/// (S4.20 P4a) SEAM-25 §3.24 BillingDocument `0x1E` (administrative, tenant scope, (S4.20 P4b1) `doc_kind:u8 ‖
/// invoice_id ‖ doc_id`): a ROUTE commit inserts its credit notes and payment records, nothing else of the family.
const FAMILY_BILLING_DOCUMENT: u8 = 0x1E;
/// (S4.20 P4b1) SEAM-25 §3.24 InvoiceInputPage `0x1D` (administrative, tenant scope, `invoice_id ‖ page:u32`): a ROUTE
/// commit inserts it, never replaces it.
const FAMILY_INVOICE_INPUT_PAGE: u8 = 0x1D;
/// (S4.20 P5a) SEAM-25 §3.24 UsageCorrection `0x1B` of the ADMINISTRATIVE domain (not the namespace-domain NodeWindow):
/// a provider commit inserts it, never replaces it.
const FAMILY_USAGE_CORRECTION: u8 = 0x1B;
/// (S4.20 P5a) SEAM-25 §3.24 LevelCarry `0x18` (administrative, tenant scope): a tick commit may point-read its own.
const FAMILY_LEVEL_CARRY: u8 = 0x18;
/// (S4.20 P5a) SEAM-25 §3.24 BillingSystem `0x1F` (administrative, system scope): a tick commit may point-read its own
/// namespace's correction sequence counter, and no other row of the family.
const FAMILY_BILLING_SYSTEM: u8 = 0x1F;
/// (S4.20 P5a) SEAM-25's correction sequence counter prefix (`nv_stx_billing::records::CORRECTION_SEQUENCE_PREFIX`, a
/// crate this L1 one does not link): the counter's key is `tenant ‖ "INV-UC" ‖ namespace`.
const CORRECTION_SEQUENCE_PREFIX: &[u8] = b"INV-UC";
/// (S4.20 P4b2) BillingDocument `doc_kind` 1, an adjustment of a draft invoice.
const BILLING_DOC_ADJUSTMENT: u8 = 1;
/// (S4.20 P4a) BillingDocument `doc_kind` 2, a credit note.
const BILLING_DOC_CREDIT_NOTE: u8 = 2;
/// (S4.20 P4a) BillingDocument `doc_kind` 3, a payment record.
const BILLING_DOC_PAYMENT_RECORD: u8 = 3;
/// (S4.20 P4b2) BillingDocument `doc_kind` 4, a usage reconciliation (its key `4 ‖ namespace_id ‖ reconciliation_id`).
const BILLING_DOC_RECONCILIATION: u8 = 4;

/// Whether `purpose` is one of the namespace-admin purposes built from a grant (`NamespaceProfileAdmin`,
/// `RoleBindingAdmin`, (S4.18 B4) `BackupPolicyAdmin`, (S4.3) `KeyRewrapAdmin` and (q143 PR 3) `BucketIntegrityAdmin`):
/// they share the owner check's exact administrative reads, the actor's own `0x0B` rows and outbox partition 0.
fn namespace_admin(purpose: ScopePurpose) -> bool {
    matches!(
        purpose,
        ScopePurpose::BackupPolicyAdmin
            | ScopePurpose::KeyRewrapAdmin
            | ScopePurpose::BucketIntegrityAdmin
            | ScopePurpose::BucketOwnershipAdmin
            | ScopePurpose::NamespaceProfileAdmin
            | ScopePurpose::RoleBindingAdmin
    )
}

/// (S4.18 T4-1b) Whether `purpose` writes its `0xB0` rows under the ticket rules: `BackupTicket`, `RestoreAdmin` and
/// (S4.18 T4-3a) `RestoreStage`. Each point-read `0xB0` row is remembered, and a write of one is insert-if-absent or a
/// compare-and-set at the revision read, never a plain put; its idempotency record and outbox events are inserted
/// ([`ScopeGate::put`]).
fn ticketed(purpose: ScopePurpose) -> bool {
    matches!(
        purpose,
        ScopePurpose::BackupTicket | ScopePurpose::RestoreAdmin | ScopePurpose::RestoreStage
    )
}

/// Whether `purpose` runs the owner check's exact administrative reads: the [`namespace_admin`] purposes and
/// `LimitsAdmin` (WP-D3-19 task 2). Only the first two may read a namespace's role bindings or put its NsPolicy stripes.
fn owner_checked(purpose: ScopePurpose) -> bool {
    namespace_admin(purpose)
        || purpose == ScopePurpose::LimitsAdmin
        // (S3.9 slice 5b B2, nv-stx5's ruling (1)) the mint reads the same two exact rows by the same mechanism
        || purpose == ScopePurpose::JobRequestedMint
        // (5b review HIGH, nv-stx5's ruling of 19 November 2026) a job request runs the profile route's owner check
        || purpose == ScopePurpose::JobRequestAdmin
}

/// What a typed operation does to a family.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FamilyOp {
    /// A point read (`get`, `get_for_update`, `get_many`).
    Get,
    /// A range read (`scan`, `outbox_after`, `heads_after`, `index_definitions_after`, `job_queue_after`,
    /// `last_audit_batch`).
    Scan,
    /// A write (`put`, `put_if_revision`, `emit`).
    Put,
    /// A delete.
    Delete,
}

/// Whether `purpose` restricts families at all: the two outbox-grant purposes, the bootstrap latch and the metering
/// reconciliation do. Listed by name, one per line.
pub fn restricts(purpose: ScopePurpose) -> bool {
    matches!(
        purpose,
        ScopePurpose::AdminAudit
            | ScopePurpose::AdminAuditSeal
            | ScopePurpose::BackupPolicyAdmin
            | ScopePurpose::BackupTicket
            | ScopePurpose::BindingAdmin
            | ScopePurpose::BindingState
            | ScopePurpose::BucketIntegrityAdmin
            | ScopePurpose::BucketOwnershipAdmin
            | ScopePurpose::BudgetGrantAdmin
            | ScopePurpose::ClusterAccountLookup
            | ScopePurpose::ClusterBootstrap
            | ScopePurpose::ClusterSessionIssue
            | ScopePurpose::ClusterSessionRead
            | ScopePurpose::ClusterSessionRevoke
            | ScopePurpose::CredentialReset
            | ScopePurpose::FeedDelivery
            | ScopePurpose::HeldKeyMarker
            | ScopePurpose::ImportAdmit
            | ScopePurpose::IngressGroups
            | ScopePurpose::IngressGroupsWrite
            | ScopePurpose::InstallationAdmin
            | ScopePurpose::JobRequestAdmin
            | ScopePurpose::JobRequestedMint
            | ScopePurpose::KeyRewrapAdmin
            | ScopePurpose::LbAdapter
            | ScopePurpose::LimitsAdmin
            | ScopePurpose::MeteringReconcile
            | ScopePurpose::NamespaceAuditSeal
            | ScopePurpose::NamespaceAuthzRead
            | ScopePurpose::NamespaceProfileAdmin
            | ScopePurpose::OutboxConsumerRegister
            | ScopePurpose::OutboxScan
            | ScopePurpose::ParityScrub
            | ScopePurpose::ProviderOwnedRead
            | ScopePurpose::ProviderOwnedRecords
            | ScopePurpose::RestoreAdmin
            | ScopePurpose::RestoreStage
            | ScopePurpose::RetireCensus
            | ScopePurpose::ProtectionCensus
            | ScopePurpose::ProtectionAudit
            | ScopePurpose::RoleBindingAdmin
            | ScopePurpose::RoleBindingRead
            | ScopePurpose::SecurityDomainRegistrationAdmin
            | ScopePurpose::SystemInventoryRead
            | ScopePurpose::TenantInventoryRead
            | ScopePurpose::SystemRoleBindingAdmin
            | ScopePurpose::TenantCreate
            | ScopePurpose::TimePolicyWrite
            | ScopePurpose::NamespaceCreate
    )
}

/// (S1.18 (C); factored for S2.7 task 3 slice 1, nv-stx3's T2 ruling) The T2 append's rights in a mutator's transaction:
/// the event inserted (narrowed to insert-if-absent by [`ScopeGate::put`]), the head read for update and put, the newest
/// batch read by range only. `AdminAudit` has these alone; `InstallationAdmin` has them beside its own rows.
pub fn admin_audit_rights(family: u8, op: FamilyOp) -> bool {
    use FamilyOp::{Get, Put, Scan};
    matches!(
        (family, op),
        (FAMILY_ADMIN_AUDIT_EVENT, Put)
            | (FAMILY_ADMIN_AUDIT_HEAD, Get | Put)
            | (FAMILY_ADMIN_AUDIT_BATCH, Scan)
    )
}

/// The grant-scoped single-namespace mutators that write insert-if-absent: `NamespaceProfileAdmin`, (S4.18 B4)
/// `BackupPolicyAdmin`, (S3.9 slice 5) `JobRequestAdmin` and (S4.10b2-1) `SecurityDomainRegistrationAdmin`.
/// `RoleBindingAdmin` has its own put rule (revoke by compare-and-set), so it is not one.
fn admin_mutator(purpose: ScopePurpose) -> bool {
    matches!(
        purpose,
        ScopePurpose::NamespaceProfileAdmin
            | ScopePurpose::BackupPolicyAdmin
            | ScopePurpose::SecurityDomainRegistrationAdmin
            | ScopePurpose::JobRequestAdmin
            | ScopePurpose::JobRequestedMint
    )
}

/// (P9 9b-3) Whether a value of administrative `family` written under `purpose` is system-owned (owner stamp all
/// zero) even when the scope carries a tenant: the bootstrap scope's ClusterBootstrap `0x2B`, TenantNameIndex `0x02` and
/// (P9 9b-3b) ProductRealm `0x03` and (P9 root login) PrincipalByLoginName `0x05`, and (S4.2-D) SystemRoot `0x2D`, whose
/// keys are system-scope. CP-019's `header_of` and its in-memory double stamp by this one rule (nv-stx5's ruling).
pub fn system_owned(purpose: ScopePurpose, family: u8) -> bool {
    match purpose {
        ScopePurpose::ClusterBootstrap => matches!(
            family,
            FAMILY_CLUSTER_BOOTSTRAP
                | FAMILY_TENANT_NAME_INDEX
                | FAMILY_PRODUCT_REALM
                | FAMILY_PRINCIPAL_BY_LOGIN_NAME
                | FAMILY_SYSTEM_ROOT
        ),
        // (S4.10 P2 (a)) a redeem's PrincipalByLoginName 0x05 is a System row, as the bootstrap's is
        ScopePurpose::CredentialReset => family == FAMILY_PRINCIPAL_BY_LOGIN_NAME,
        // (S3.6 slice 1a) the TenantCreate scope writes its new tenant's 0x01 and root 0x04 under that tenant, and its
        // system-scope rows (the name index, its actor's AdminIdempotency and the system T2 event and head) all-zero
        ScopePurpose::TenantCreate => matches!(
            family,
            FAMILY_TENANT_NAME_INDEX
                | FAMILY_ADMIN_IDEMPOTENCY
                | FAMILY_ADMIN_AUDIT_EVENT
                | FAMILY_ADMIN_AUDIT_HEAD
                | FAMILY_ADMIN_AUDIT_BATCH
        ),
        // (S3.6 slice 1b) the namespace create's administrative rows: its actor's AdminIdempotency and the system T2
        // event and head all-zero; its tenant's NamespaceNameIndex 0x2E is (tenant, 0) (an administrative family only:
        // CP-019 asks this for administrative records alone)
        ScopePurpose::NamespaceCreate => matches!(
            family,
            FAMILY_ADMIN_IDEMPOTENCY
                | FAMILY_ADMIN_AUDIT_EVENT
                | FAMILY_ADMIN_AUDIT_HEAD
                | FAMILY_ADMIN_AUDIT_BATCH
        ),
        _ => false,
    }
}

/// The purpose-level family table: whether `op` on (`domain`, `family`) is admitted under `purpose` before the cursor
/// rules ([`ScopeGate::put`]). Every purpose that does not [`restricts`] admits everything (unchanged behaviour).
pub fn family_admitted(
    purpose: ScopePurpose,
    domain: DomainClass,
    family: u8,
    op: FamilyOp,
) -> bool {
    use FamilyOp::{Delete, Get, Put, Scan};
    // SEAM-03 INV-MD-02: (S4.10b2-1, nv-stx's condition 6) only purpose 59 writes a SecurityDomainRegistration 0xC3
    // row; every other purpose, restricted or not, is refused any 0xC3 write, delete or range read (an unrestricted
    // purpose keeps its point get; a restricted one has none unless its own arm names it)
    if domain == DomainClass::Namespace
        && family == FAMILY_SECURITY_DOMAIN_REGISTRATION
        && purpose != ScopePurpose::SecurityDomainRegistrationAdmin
        && op != Get
    {
        return false;
    }
    if !restricts(purpose) {
        return true;
    }
    if purpose == ScopePurpose::TimePolicyWrite {
        // SEAM-03 INV-MD-02: (SEAM-06 §3.15.5, nv-stx5's condition 4) the TimePolicy change is CP-019's raw-key
        // transaction (`time_state::update_time_policy`), never a scoped store path: nothing through the gate
        return false;
    }
    if purpose == ScopePurpose::ClusterBootstrap {
        // SEAM-03 INV-MD-02: the system-scope bootstrap scope reaches its one latch (nv-stx5, Q1) and (P9 9b-3, nv-stx5's
        // ruling of 13 November 2026) T1's three tenant rows, (P9 9b-3b) the first ProductRealm `0x03` and (P9 root
        // login) the root's PrincipalByLoginName `0x05` and LocalCredential `0x25`, and (S4.2-D) the SystemRoot `0x2D`,
        // point gets and writes only: no range read, no delete. The headers, and insert-if-absent for the T1 rows, are
        // the gate's (`own_key`, `put`), as is which scope (latched tenant or none) reaches which row
        return domain == DomainClass::Administrative
            && matches!(
                family,
                FAMILY_CLUSTER_BOOTSTRAP
                    | FAMILY_TENANT_RECORD
                    | FAMILY_TENANT_NAME_INDEX
                    | FAMILY_PRINCIPAL
                    | FAMILY_PRODUCT_REALM
                    | FAMILY_PRINCIPAL_BY_LOGIN_NAME
                    | FAMILY_LOCAL_CREDENTIAL
                    | FAMILY_SYSTEM_ROOT
            )
            && matches!(op, Get | Put);
    }
    if purpose == ScopePurpose::ClusterSessionRead {
        // SEAM-03 INV-MD-02: (nv-stx5's ruling, conditions 3 and 4) the verifier's three administrative rows, point
        // gets only: no range read, no write, no delete
        return domain == DomainClass::Administrative
            && matches!(
                family,
                FAMILY_CREDENTIAL_HASH_INDEX | FAMILY_SESSION | FAMILY_PRINCIPAL
            )
            && op == Get;
    }
    // (5b review HIGH, nv-stx5's ruling of 19 November 2026) a job request's owner check reads the same two rows
    if (namespace_admin(purpose) || purpose == ScopePurpose::JobRequestAdmin)
        && domain == DomainClass::Administrative
    {
        // SEAM-03 INV-MD-02: (KMS 2e (ii-a2), nv-stx5's ruling B) the owner check's point gets only: its own tenant's
        // TenantRecord 0x01 and its own actor's Principal 0x04, each one exact key (`ScopeGate` pins the bytes); no
        // other administrative family, no range read, no write
        return matches!(family, FAMILY_TENANT_RECORD | FAMILY_PRINCIPAL) && op == Get;
    }
    if purpose == ScopePurpose::BindingAdmin && domain == DomainClass::Administrative {
        // SEAM-03 INV-MD-02: (S2.7 task 3, nv-stx5's item 3) the pin check's one administrative read: a point get (with
        // its lock) of an installation of the scope's own tenant (`ScopeGate` pins the prefix); no write, no range
        return family == FAMILY_TENANT_INSTALLATION && op == Get;
    }
    if purpose == ScopePurpose::AdminAudit {
        // SEAM-03 INV-MD-02: (S1.18 (C), nv-stx5's yes) the append's three families: the event inserted (narrowed to
        // insert-if-absent by `ScopeGate::put`), the head read for update and put, the newest batch read by range only
        return domain == DomainClass::Administrative && admin_audit_rights(family, op);
    }
    if purpose == ScopePurpose::InstallationAdmin {
        // SEAM-03 INV-MD-02: (S2.7 task 3 slice 1, nv-stx5's ruling) one installation row and the actor's own
        // idempotency rows (get, insert-if-absent: `ScopeGate::put`), the owner check's two rows read only (each pinned
        // to its exact key by `ScopeGate`), and the T2 append's rights; nothing in any namespace
        return domain == DomainClass::Administrative
            && (admin_audit_rights(family, op)
                || matches!(
                    (family, op),
                    (
                        FAMILY_TENANT_INSTALLATION | FAMILY_ADMIN_IDEMPOTENCY,
                        Get | Put
                    ) | (FAMILY_TENANT_RECORD | FAMILY_PRINCIPAL, Get)
                )
                // SEAM-03 INV-MD-02: (S3.6 task 1 list, nv-stx5's yes, 18 Nov) the list's range read of the scope
                // tenant's own installations, confined to that prefix by `ScopeGate::scan_range` (condition C1)
                || (family == FAMILY_TENANT_INSTALLATION && op == Scan));
    }
    if purpose == ScopePurpose::TenantInventoryRead {
        // SEAM-03 INV-MD-02: (S4.19 T1 slice 3, nv-stx5's yes, 18 Nov, purpose 42, C1) read only: no Put, no Delete and
        // no audit/T2 family is admitted, whatever the key
        // SEAM-03 INV-MD-02: (S4.19 T1 slice 3, nv-stx5's yes, 18 Nov, purpose 42, C2/C3) its own tenant's 0x01 by
        // point get and its tenant-homed 0x04 rows by point get and range read (`ScopeGate` pins each key and bound to
        // the scope tenant's header); never 0x25 credentials, never the 0x05 login index, nothing in another domain
        return domain == DomainClass::Administrative
            && matches!(
                (family, op),
                (FAMILY_TENANT_RECORD, Get) | (FAMILY_PRINCIPAL, Get | Scan)
            );
    }
    if purpose == ScopePurpose::SystemInventoryRead {
        // SEAM-03 INV-MD-02: (S4.19 T1 slice 5, purpose 44) read only: the System TenantNameIndex 0x02 by its one bounded
        // range read and the TenantRecord 0x01 rows by point get (`ScopeGate` pins the range to the System header and
        // each 0x01 key to one tenant's exact key); no Put, no Delete, no 0x02 point read, no 0x01 range read, no
        // Principal 0x04, no audit/T2 family, nothing in another domain
        return domain == DomainClass::Administrative
            && matches!(
                (family, op),
                (FAMILY_TENANT_NAME_INDEX, Scan) | (FAMILY_TENANT_RECORD, Get)
            );
    }
    if purpose == ScopePurpose::AdminAuditSeal {
        // SEAM-03 INV-MD-02: (S1.18 (C), nv-stx5's yes) the sealer reads events by range and inserts batches; it never
        // touches the head
        return domain == DomainClass::Administrative
            && matches!(
                (family, op),
                (FAMILY_ADMIN_AUDIT_EVENT, Scan) | (FAMILY_ADMIN_AUDIT_BATCH, Get | Put)
            );
    }
    if purpose == ScopePurpose::ClusterAccountLookup {
        // SEAM-03 INV-MD-02: (S1.18 issuer, nv-stx5's ruling Q2) the account lookup's four administrative rows, point
        // gets only: no range read, no write, no delete
        return domain == DomainClass::Administrative
            && matches!(
                family,
                FAMILY_PRODUCT_REALM
                    | FAMILY_PRINCIPAL_BY_LOGIN_NAME
                    | FAMILY_PRINCIPAL
                    | FAMILY_LOCAL_CREDENTIAL
            )
            && op == Get;
    }
    if purpose == ScopePurpose::ClusterSessionIssue {
        // SEAM-03 INV-MD-02: (S1.18 issuer, nv-stx5's ruling Q3 (a)) point reads of the credential and the principal
        // (CP-019 reads both for update), writes of the session and its index (narrowed to insert-if-absent by
        // `ScopeGate::put`); no range read, no delete, nothing else
        return domain == DomainClass::Administrative
            && matches!(
                (family, op),
                (FAMILY_LOCAL_CREDENTIAL | FAMILY_PRINCIPAL, Get)
                    | (FAMILY_SESSION | FAMILY_CREDENTIAL_HASH_INDEX, Put)
            );
    }
    if purpose == ScopePurpose::CredentialReset {
        // SEAM-03 INV-MD-02: (S4.10 P2 (a)) the target's principal read; its credentials read, range-read (its own
        // prefix, `ScopeGate::scan_range`) and written; the tenant's resets read and written; System login names read
        // and written (`ScopeGate::put` narrows every write to insert-if-absent or compare-and-set); no delete
        return domain == DomainClass::Administrative
            && matches!(
                (family, op),
                (FAMILY_PRINCIPAL, Get)
                    | (FAMILY_LOCAL_CREDENTIAL, Get | Scan | Put)
                    | (
                        FAMILY_CREDENTIAL_RESET | FAMILY_PRINCIPAL_BY_LOGIN_NAME,
                        Get | Put
                    )
            );
    }
    if purpose == ScopePurpose::ClusterSessionRevoke {
        // SEAM-03 INV-MD-02: (S4.21 cluster logout, nv-stx5's conditions of 16 November 2026) a point get of the index,
        // a point get (CP-019 takes it for update) and a write of the session, narrowed by `ScopeGate::put` to a
        // compare-and-set at a revision; no 0x29 write, no range read, no delete, nothing else
        return domain == DomainClass::Administrative
            && matches!(
                (family, op),
                (FAMILY_CREDENTIAL_HASH_INDEX, Get) | (FAMILY_SESSION, Get | Put)
            );
    }
    if purpose == ScopePurpose::NamespaceAuthzRead {
        // SEAM-03 INV-MD-02: (S4.21, nv-stx5's ruling of 14 November 2026, items 2, 3 and 5) read only: its own
        // namespace's 0x43 rows (point get, the one bounded range read), its NsPolicy stripe 0 and its subject's 0x04
        // (point gets, each pinned to one exact key by `ScopeGate`); no write, no delete, no other family or domain
        return match domain {
            DomainClass::Administrative => family == FAMILY_PRINCIPAL && op == Get,
            DomainClass::Namespace => matches!(
                (family, op),
                (FAMILY_NAMESPACE_ROLE_BINDING, Get | Scan) | (FAMILY_POLICY_STRIPE, Get)
            ),
            // SEAM-03 INV-MD-61 OD-MD-36: (S3.6 slice 1b, nv-stx5's condition 5) its own namespace's NamespaceOwnership
            // 0x02 row, one point get pinned to the scope's exact (tenant, namespace) key: the namespace-authority lookup
            DomainClass::Infrastructure => family == FAMILY_NAMESPACE_OWNERSHIP && op == Get,
            _ => false,
        };
    }
    if purpose == ScopePurpose::BudgetGrantAdmin {
        // SEAM-03 INV-MD-02: (S4.19 T3, nv-stx5's C2 rules) its tenant's BudgetGrant 0x0A rows (point get, put, the one
        // bounded tenant range read), the infrastructure audit partition 0 (event put, head get and put) and the three
        // exact administrative point gets; `ScopeGate` pins every key, expect and range (`budget`). No delete, no other
        // family or domain
        // SEAM-03 INV-MD-02: (OD-TEL-24 follow-up, nv-stx5's yes, condition 3) and the one range read of partition 0's
        // AuditBatch 0x14 rows (the append's newest-batch read, `ScopeGate::scan_range` pins the range exactly); never a
        // 0x14 point get or write
        return match domain {
            DomainClass::Infrastructure => matches!(
                (family, op),
                (FAMILY_BUDGET_GRANT, Get | Put | Scan)
                    | (FAMILY_INFRA_AUDIT_EVENT, Put)
                    | (FAMILY_INFRA_AUDIT_HEAD, Get | Put)
                    | (FAMILY_INFRA_AUDIT_BATCH, Scan)
            ),
            DomainClass::Administrative => {
                matches!(
                    family,
                    FAMILY_LIMITS_CONFIG | FAMILY_TENANT_RECORD | FAMILY_PRINCIPAL
                ) && op == Get
            }
            _ => false,
        };
    }
    if purpose == ScopePurpose::RetireCensus {
        // SEAM-03 INV-MD-02: (S4.3 PR-C C1, nv-stx5's ruling R-S43C1) read only: its own namespace's RecordDirectory
        // 0x22 (plain, and grouped under 0xE7, whose logical family this is), StagingLease 0x24 and SupersedingEnvelope
        // 0x26 rows, point get and range read; no write, no delete, no other family or domain
        // SEAM-03 INV-MD-02: (S4.3 slices (a)+(b), the SEAM-03 owner's widening; no purpose 49) and point gets of its
        // own namespace's RecordOwner 0x2B rows, so a key-rewrap step names a selected record's object and generation;
        // never a 0x2B range read or write
        return domain == DomainClass::Namespace
            && matches!(
                (family, op),
                (
                    FAMILY_RECORD_DIRECTORY | FAMILY_STAGING_LEASE | FAMILY_SUPERSEDING_ENVELOPE,
                    Get | Scan
                ) | (FAMILY_RECORD_OWNER, Get)
            );
    }
    if purpose == ScopePurpose::ProtectionCensus {
        // SEAM-03 INV-MD-02: (S4.32 S6r, nv-stx-6e's P1, purpose 57) read only: its own namespace's RecordDirectory 0x22
        // rows (plain, and grouped under 0xE7, whose logical family this is), point get and range read; never 0x24,
        // 0x26 or 0x2B, no write, no delete, no marker, no other family or domain
        // SEAM-03 INV-MD-02: (P8) and point gets of its own namespace's StripeDescriptor 0x25 rows (an EC stripe's m),
        // keyed by the stripe a 0x22 row of the same snapshot names; never a 0x25 range read or write
        return domain == DomainClass::Namespace
            && matches!(
                (family, op),
                (FAMILY_RECORD_DIRECTORY, Get | Scan) | (STRIPE_DESCRIPTOR_FAMILY, Get)
            );
    }
    if purpose == ScopePurpose::ProtectionAudit {
        // SEAM-03 INV-MD-02: (S4.32 S6r PR C, XO ruling option 1, purpose 58) the outbox emit of one audit event and
        // nothing else: the event put and partition 0's head get and put, in its own namespace. `ScopeGate` pins the
        // partition, the event's kind and actor, insert-if-absent, the head's compare-and-set and one of each
        return domain == DomainClass::Namespace
            && matches!(
                (family, op),
                (FAMILY_OUTBOX_EVENT, Put) | (FAMILY_OUTBOX_PARTITION_HEAD, Get | Put)
            );
    }
    if purpose == ScopePurpose::IngressGroups {
        // SEAM-03 INV-MD-02: (S5.8 slice 1, nv-stx5's ruling of 15 November 2026, item 3 (b), (c)) infrastructure
        // IngressGroup 0x0B point gets only (`ScopeGate` pins each to one exact key); no range read, no write, no delete,
        // no other family or domain
        return domain == DomainClass::Infrastructure
            && family == FAMILY_INGRESS_GROUP
            && op == Get;
    }
    if purpose == ScopePurpose::IngressGroupsWrite {
        // SEAM-03 INV-MD-02: (S5.8 slice 2, nv-stx5's rulings (A) and the 0x04 guard, nv-stx7's binding lock) the
        // infrastructure IngressGroup 0x0B by point get (for update) and put (narrowed to compare-and-put by
        // `ScopeGate::put`), and point gets of the grant principal's 0x04 and the decided System 0x06 (`ScopeGate`
        // pins each to one exact key); never the audit families 0x20-0x22 (the joined AdminAudit scope's), no range
        // read, no delete, nothing else
        return match domain {
            DomainClass::Infrastructure => {
                family == FAMILY_INGRESS_GROUP && matches!(op, Get | Put)
            }
            DomainClass::Administrative => {
                matches!(family, FAMILY_PRINCIPAL | FAMILY_ROLE_BINDING) && op == Get
            }
            _ => false,
        };
    }
    if purpose == ScopePurpose::RoleBindingRead {
        // SEAM-03 INV-MD-02: (S5.8 slice 1, nv-stx5's ruling of 15 November 2026, item 4 (b)-(d)) read only: the System
        // RoleBinding 0x06 rows by point get and the one range read, and the subject's 0x04 by point get (`ScopeGate`
        // pins the keys to the System header and the subject's system-home row); no write, no delete, nothing else
        return domain == DomainClass::Administrative
            && matches!(
                (family, op),
                (FAMILY_ROLE_BINDING, Get | Scan) | (FAMILY_PRINCIPAL, Get)
            );
    }
    if purpose == ScopePurpose::JobRequestedMint {
        // SEAM-03 INV-MD-02: (S3.9 slice 5b B2, nv-stx5's ruling of 18 November 2026 (1)-(3)) point gets only, each pinned
        // to one exact key by `ScopeGate`: the tenant's 0x01, the requester's 0x04 and its credential's 0x28
        // (administrative), the event's 0x70, its Job 0x82 and the 0x44 it names (namespace); the one write is the
        // mint's audit: an outbox partition 0 event (insert, `audit.required` only) with its head (compare-and-set) and
        // the dedupe marker 0x0B (insert-if-absent, one exact key per event). No range read, no delete, nothing else
        return match domain {
            DomainClass::Administrative => {
                matches!(
                    family,
                    FAMILY_TENANT_RECORD | FAMILY_PRINCIPAL | FAMILY_SESSION
                ) && op == Get
            }
            DomainClass::Namespace => matches!(
                (family, op),
                (
                    FAMILY_OUTBOX_EVENT | FAMILY_OUTBOX_PARTITION_HEAD,
                    Get | Put
                ) | (FAMILY_JOB | FAMILY_DESTINATION_GRANT, Get)
                    | (FAMILY_IDEMPOTENCY, Get | Put)
            ),
            _ => false,
        };
    }
    if purpose == ScopePurpose::SystemRoleBindingAdmin {
        // SEAM-03 INV-MD-02: (S4.2-C) the System grant's rows: the actor's and subject's 0x04 read, the System 0x06 rows
        // read and inserted, the first-grant marker read and inserted, the actor's AdminIdempotency 0x0B and the T2
        // append's 0x20/0x21/0x22 as AdminAudit has them (`ScopeGate` pins every key under the System header and
        // narrows every write to insert-if-absent, the head to compare-and-set); no delete, no other family or domain
        return domain == DomainClass::Administrative
            && matches!(
                (family, op),
                (FAMILY_PRINCIPAL, Get)
                    | (FAMILY_ROLE_BINDING, Get | Scan | Put)
                    | (FAMILY_SYSTEM_FIRST_GRANT, Get | Put)
                    | (FAMILY_ADMIN_IDEMPOTENCY, Get | Put)
                    | (FAMILY_ADMIN_AUDIT_EVENT, Put)
                    | (FAMILY_ADMIN_AUDIT_HEAD, Get | Put)
                    | (FAMILY_ADMIN_AUDIT_BATCH, Scan)
            );
    }
    if purpose == ScopePurpose::TenantCreate {
        // SEAM-03 INV-MD-02: (S3.6 slice 1a) the tenant create's rows: the actor's system-home 0x04 and the System 0x06
        // rows read for its decision; the new tenant's 0x01, its root's 0x04 and the name's 0x02 read and inserted; the
        // actor's AdminIdempotency 0x0B and the T2 append's 0x20/0x21/0x22 as AdminAudit has them (`ScopeGate` pins
        // every key and narrows every write to insert-if-absent, the head to compare-and-set); no delete, no other
        // family or domain
        return domain == DomainClass::Administrative
            && matches!(
                (family, op),
                (FAMILY_PRINCIPAL, Get | Put)
                    | (FAMILY_ROLE_BINDING, Get | Scan)
                    | (FAMILY_TENANT_RECORD, Get | Put)
                    | (FAMILY_TENANT_NAME_INDEX, Get | Put)
                    | (FAMILY_ADMIN_IDEMPOTENCY, Get | Put)
                    | (FAMILY_ADMIN_AUDIT_EVENT, Put)
                    | (FAMILY_ADMIN_AUDIT_HEAD, Get | Put)
                    | (FAMILY_ADMIN_AUDIT_BATCH, Scan)
            );
    }
    if purpose == ScopePurpose::NamespaceCreate {
        // SEAM-03 INV-MD-02: (S3.6 slice 1b) the namespace create's rows, by domain: the actor's system-home 0x04 and
        // the System 0x06 rows read for its decision, the tenant's 0x01 read; the tenant's NamespaceNameIndex 0x2E, the
        // actor's AdminIdempotency 0x0B and the T2 append's 0x20/0x21/0x22 as AdminAudit has them; the infrastructure
        // NamespaceOwnership 0x02; the new namespace's fence 0x0F, profile 0xC0 and stripes 0x05 (`ScopeGate` pins every
        // key and narrows every write to insert-if-absent, the head to compare-and-set); no delete, no other family
        return match domain {
            DomainClass::Administrative => matches!(
                (family, op),
                (FAMILY_PRINCIPAL | FAMILY_TENANT_RECORD, Get)
                    | (FAMILY_ROLE_BINDING, Get | Scan)
                    | (FAMILY_NAMESPACE_NAME_INDEX, Get | Put)
                    | (FAMILY_ADMIN_IDEMPOTENCY, Get | Put)
                    | (FAMILY_ADMIN_AUDIT_EVENT, Put)
                    | (FAMILY_ADMIN_AUDIT_HEAD, Get | Put)
                    | (FAMILY_ADMIN_AUDIT_BATCH, Scan)
            ),
            DomainClass::Infrastructure => {
                matches!((family, op), (FAMILY_NAMESPACE_OWNERSHIP, Get | Put))
            }
            DomainClass::Namespace => matches!(
                (family, op),
                (
                    FAMILY_NAMESPACE_FENCE
                        | FAMILY_NAMESPACE_SECURITY_PROFILE
                        | FAMILY_POLICY_STRIPE,
                    Get | Put
                )
            ),
            _ => false,
        };
    }
    if purpose == ScopePurpose::LimitsAdmin {
        return match domain {
            // SEAM-03 INV-MD-02: (WP-D3-19 task 2) its tenant's LimitsConfig documents by point get and compare-and-set
            // put only; `ScopeGate` narrows the keys to the target's and its tenant's, and a put to the target's. A
            // namespace target's owner check reads 0x01 and 0x04 by point get, each pinned to one exact key by
            // `ScopeGate` (the scope's tenant's 0x01 and its actor's 0x04, for either target)
            // (S4.2-B) and, for a tenant target only (`ScopeGate` pins each key to the tenant target, its actor and its
            // tenant's header, or the System header for the role check): its actor's AdminIdempotency 0x0B, the T2
            // append's 0x20/0x21/0x22 as AdminAudit has them, and the System 0x06 rows read only
            DomainClass::Administrative => matches!(
                (family, op),
                (FAMILY_LIMITS_CONFIG, Get | Put)
                    | (FAMILY_TENANT_RECORD | FAMILY_PRINCIPAL, Get)
                    | (FAMILY_ADMIN_IDEMPOTENCY, Get | Put)
                    | (FAMILY_ADMIN_AUDIT_EVENT, Put)
                    | (FAMILY_ADMIN_AUDIT_HEAD, Get | Put)
                    | (FAMILY_ADMIN_AUDIT_BATCH, Scan)
                    | (FAMILY_ROLE_BINDING, Get | Scan)
            ),
            // SEAM-03 INV-MD-02: (a namespace target, XO ruling R(1) of 14 November 2026) the mutation's own
            // idempotency record and its T1 outbox emit, as NamespaceProfileAdmin; `ScopeGate` narrows each to the
            // scope's actor and partition 0. (S4.19 slice (c), SEAM-21 owner nv-stx8's ruling (B) of 14 November
            // 2026) the namespace usage read: its own BucketRecord 0x03 rows by point get and range read and their
            // UsageCounterShard 0x61 rows by point get, read only (no put or delete of either)
            // (S4.19 T3, nv-stx5's C2 rules) and the accepted grant's install: GrantInstance 0x62 get and put, and a
            // put of the namespace's OWN 0x61 shards only (`ScopeGate` pins scope_kind 0x03 and the scope's namespace;
            // a 0x04 bucket shard stays read-only). (S4.19 T3 orchestration) and the `/limits` read's range read of its
            // own namespace's 0x62 rows (the enforced generation; `scan_of` refuses it to a tenant target)
            DomainClass::Namespace => matches!(
                (family, op),
                (FAMILY_IDEMPOTENCY, Get | Put)
                    | (FAMILY_OUTBOX_EVENT, Put)
                    | (FAMILY_OUTBOX_PARTITION_HEAD, Get | Put)
                    | (FAMILY_BUCKET_RECORD, Get | Scan)
                    // (S4.19 PR-A) every shard of a bucket by range read (`ScopedRange::bucket_shards`); (S4.19 T3)
                    // a put of the namespace's own 0x03 shards only, narrowed by `ScopeGate`
                    | (FAMILY_USAGE_COUNTER_SHARD, Get | Put | Scan)
                    | (FAMILY_GRANT_INSTANCE, Get | Put | Scan)
                    // (S4.19 metering-on follow-up, C1) and the bucket's unfolded UsageDelta 0x64 rows by range read
                    // only (`ScopedRange::bucket_deltas`), in the same snapshot; no get, put or delete of them
                    | (FAMILY_USAGE_DELTA, Scan)
            ),
            _ => false,
        };
    }
    // SEAM-03 INV-MD-02: (S4.20 P1b-3a, nv-stx5's C1, C6) a provider's read: its (provider, origin) row's administrative
    // families by point get and range read only; `ScopeGate::get` and `scan_range` narrow the family, the key and the
    // bounds. No write, no delete, nothing in any other domain
    if purpose == ScopePurpose::ProviderOwnedRead {
        return domain == DomainClass::Administrative && matches!(op, Get | Scan);
    }
    if purpose == ScopePurpose::ProviderOwnedRecords {
        return match domain {
            // SEAM-03 INV-MD-02: (S4.20 P1b-1, nv-stx5's B2, B5) its table's administrative families, written only;
            // `ScopeGate::put` narrows the family, the key and the write kind; (S4.20 P4a) a ROUTE scope also point-reads
            // them (`ScopeGate::get` refuses a tick's), never a range
            DomainClass::Administrative => matches!(op, Put | Get),
            // SEAM-03 INV-MD-30: (nv-stx5's A2) its own consumer's cursor rows (get, compare-and-set forward) and the
            // partition heads it reads the last committed order from; (S4.20 P3) a ROUTE scope's (one with an actor)
            // own actor's Idempotency 0x0B rows (get, insert-if-absent), and its T1 audit row on partition 0 (the event
            // inserted, the head moved by compare-and-set): `ScopeGate::route_audit_key` and `put` pin each
            DomainClass::Namespace => matches!(
                (family, op),
                (FAMILY_OUTBOX_CONSUMER, Get | Put)
                    | (FAMILY_OUTBOX_PARTITION_HEAD, Get | Put)
                    | (FAMILY_IDEMPOTENCY, Get | Put)
                    | (FAMILY_OUTBOX_EVENT, Put)
            ),
            _ => false,
        };
    }
    // SEAM-03 INV-MD-02: (S4.18 T4-3a; ruling Q2, nv-stx2's SEAM-03 conditions) a staging scope inserts, range-reads
    // and deletes its restore's 0x31 rows (`ScopeGate::staged_write` and `staged_range` pin the restore's own header);
    // it never point-reads one, and no other purpose's arm names the 0x31 domain
    if purpose == ScopePurpose::RestoreStage && domain == DomainClass::NamespaceStaging {
        return matches!(op, Put | Scan | Delete);
    }
    // SEAM-03 INV-MD-02: a grant scope reaches its own namespace's domain only
    if domain != DomainClass::Namespace {
        return false;
    }
    // Arms listed by purpose name; `_` stays last.
    match purpose {
        // SEAM-03 INV-MD-02: (S4.18 B4) the namespace's own BackupPolicy 0xB0 (kind 0x01 only, `ScopeGate` narrows)
        // and Destination 0x0E rows, point get and insert-if-absent; no range read, no delete; plus the same
        // idempotency record and outbox emit as NamespaceProfileAdmin
        ScopePurpose::BackupPolicyAdmin => matches!(
            (family, op),
            (FAMILY_BACKUP_RECORD | FAMILY_DESTINATION, Get | Put)
                | (FAMILY_IDEMPOTENCY, Get | Put)
                | (FAMILY_OUTBOX_EVENT, Put)
                | (FAMILY_OUTBOX_PARTITION_HEAD, Get | Put)
        ),
        // SEAM-03 INV-MD-02: (S3.9 slice 5, nv-stx5's option (a) of 18 November 2026) a job request writes exactly its
        // own actor's idempotency record and outbox partition 0 (its T1 audit row and its one job.requested event);
        // `ScopeGate` narrows each to the actor and partition 0, the events to insert-if-absent and their classes.
        // Read only, for the route's 403 in the same transaction: the source bucket's binding head and rows and the
        // DestinationGrant 0x44 row that must cover the job's output
        ScopePurpose::JobRequestAdmin => matches!(
            (family, op),
            (FAMILY_IDEMPOTENCY, Get | Put)
                | (FAMILY_OUTBOX_EVENT, Put)
                | (FAMILY_OUTBOX_PARTITION_HEAD, Get | Put)
                | (FAMILY_PLUGIN_BINDING, Get | Scan)
                | (FAMILY_DESTINATION_GRANT, Get)
                // (5b review HIGH, nv-stx5's ruling of 19 November 2026) the namespace's own role bindings, read only:
                // a member's `mgmt:namespaces.jobs.create` grant (namespace.admin)
                | (FAMILY_NAMESPACE_ROLE_BINDING, Get | Scan)
        ),
        // SEAM-03 INV-MD-02: S6.25 (F) ruling 2 (SEAM-14), the scan's reads, the job rows, the own cursor, and the
        // event's bucket and version read-only
        // SEAM-03 INV-MD-02: (S6.23 MAJOR-B, nv-stx5's yes of 18 November 2026, item 2) a returning node's marker
        // write: ONLY puts of its own namespace's HeldKeyMarker 0x1D rows; no read, range read, delete or other family
        ScopePurpose::HeldKeyMarker => family == FAMILY_HELD_KEY_MARKER && op == Put,
        ScopePurpose::FeedDelivery => matches!(
            (family, op),
            (FAMILY_OUTBOX_EVENT, Get | Scan)
                | (FAMILY_OUTBOX_CONSUMER, Get | Put)
                | (FAMILY_JOB, Get | Put)
                | (FAMILY_JOB_QUEUE_INDEX, Get | Scan | Put | Delete)
                | (FAMILY_JOB_IDEMPOTENCY_INDEX, Get | Put)
                | (FAMILY_BUCKET_RECORD | FAMILY_OBJECT_VERSION, Get)
                // SEAM-03 INV-MD-02: WP-D1-07 task 3 part 2 (rulings of 10 November 2026), the event's bucket's
                // binding head and rows read only, so a delivery under the grant follows the same binding plan as one
                // under a live context (SEAM-16 INV-EXT-18)
                | (FAMILY_PLUGIN_BINDING, Get | Scan)
                // SEAM-03 INV-MD-02: (S3.7 task 4a; nv-stx5's SEAM-03, nv-stx7's SEAM-14 and nv-stx3's SEAM-18 rulings
                // of 18 November 2026) the one outbox write of a job step that ends its job: an ext.job.finished
                // event in partition 0, inserted, with the head moved by compare-and-set; `ScopeGate::put` and
                // `ScopeGate::marker` narrow it to exactly that
                | (FAMILY_OUTBOX_EVENT, Put)
                | (FAMILY_OUTBOX_PARTITION_HEAD, Get | Put)
        ),
        // SEAM-03 INV-MD-61: (S4.20 slice 1, nv-stx5's ruling Q2) the LB adapter's one write: outbox partition 0 (event
        // insert-if-absent, head get and compare-and-set), the scope's own producer's 0x0B rows (get,
        // insert-if-absent) and NsPolicy stripe 0 (get only); `ScopeGate` narrows each key. No scan, no other family.
        // (S4.21 task 5, nv-stx's conditions (b), (c)) a 0x0B delete is admitted here and narrowed by
        // `ScopeGate::delete` to the guarded point delete of the retention bound; no other delete
        ScopePurpose::LbAdapter => matches!(
            (family, op),
            (FAMILY_IDEMPOTENCY, Get | Put | Delete)
                | (FAMILY_OUTBOX_EVENT, Put)
                | (FAMILY_OUTBOX_PARTITION_HEAD, Get | Put)
                | (FAMILY_POLICY_STRIPE, Get)
        ),
        // SEAM-03 INV-MD-02: §3.3 (CT-MD-61), a MeteringReconcile scope reads 0x61 and 0x63 only and writes nothing
        ScopePurpose::MeteringReconcile => matches!(
            (family, op),
            (
                FAMILY_USAGE_COUNTER_SHARD | FAMILY_USAGE_RECONCILIATION,
                Get | Scan
            )
        ),
        // SEAM-03 INV-MD-02: (KMS 2e, nv-stx5 condition 5) the namespace's own 0xC0 rows; a write is admitted here and
        // narrowed to insert-if-absent by `ScopeGate::put`; no delete
        // (KMS 2e (ii-a2)) plus the mutation's own idempotency record and its outbox emit; `ScopeGate` narrows each to
        // the scope's actor and partition 0
        ScopePurpose::NamespaceProfileAdmin => matches!(
            (family, op),
            (FAMILY_NAMESPACE_SECURITY_PROFILE, Get | Scan | Put)
                // (S4.7) the namespace's own role bindings, read only: a member's namespace.key-admin grant
                | (FAMILY_NAMESPACE_ROLE_BINDING, Get | Scan)
                // (S4.10b2-2) the selected default's own SecurityDomainRegistration, by exact key (`profile_key`):
                // read only, no range read; the write stays purpose 59's alone
                | (FAMILY_SECURITY_DOMAIN_REGISTRATION, Get)
                | (FAMILY_IDEMPOTENCY, Get | Put)
                | (FAMILY_OUTBOX_EVENT, Put)
                | (FAMILY_OUTBOX_PARTITION_HEAD, Get | Put)
        ),
        // SEAM-03 INV-MD-02: (S4.20 P1b-2a, nv-stx5's R1) its own consumer's cursor rows, point get and a write that
        // `ScopeGate::put` narrows to the insert-if-absent of a fresh row; nothing else
        ScopePurpose::OutboxConsumerRegister => {
            matches!((family, op), (FAMILY_OUTBOX_CONSUMER, Get | Put))
        }
        // SEAM-03 INV-MD-02: (S4.3 slices (a)+(b), purpose 48) a key-rewrap step's admit and finish: the namespace's own
        // role bindings, read only (a member's namespace.key-admin grant), the actor's own idempotency record (narrowed
        // by `ScopeGate::put` to insert-if-absent or the finish's compare-and-set) and its outbox emit; no record, no
        // SupersedingEnvelope, no delete
        ScopePurpose::KeyRewrapAdmin => matches!(
            (family, op),
            (FAMILY_NAMESPACE_ROLE_BINDING, Get | Scan)
                | (FAMILY_IDEMPOTENCY, Get | Put)
                | (FAMILY_OUTBOX_EVENT, Put)
                | (FAMILY_OUTBOX_PARTITION_HEAD, Get | Put)
        ),
        // SEAM-03 INV-MD-02: S6.25 (F) ruling 3 (SEAM-14), outbox partition reads and cursor reads; no write at all
        ScopePurpose::OutboxScan => matches!(
            (family, op),
            (FAMILY_OUTBOX_EVENT, Get | Scan) | (FAMILY_OUTBOX_CONSUMER, Get)
        ),
        // SEAM-03 INV-MD-02: (S4.12b M3, SEAM-14 owner nv-stx7's ruling M1 of 16 November 2026) the scrub reads its
        // namespace's rows; a repair writes only its placement switch (RecordDirectory 0x22) and its marker (0x16);
        // no delete and no other write (no retire, sweep, compaction cursor, outbox or publication)
        ScopePurpose::ParityScrub => match op {
            Get | Scan => true,
            Put => matches!(family, FAMILY_RECORD_DIRECTORY | FAMILY_PUBLICATION_MARKER),
            Delete => false,
        },
        // SEAM-03 INV-MD-02: (S4.7 slice 5, nv-stx5's ruling of 14 November 2026) the namespace's own 0x43 rows, read
        // and written (narrowed by `ScopeGate::put` to insert-if-absent or Active -> Revoked), its namespace NsPolicy
        // stripes (the all-stripe bump), the actor's own idempotency record and outbox partition 0; no delete
        ScopePurpose::RoleBindingAdmin => matches!(
            (family, op),
            (FAMILY_NAMESPACE_ROLE_BINDING, Get | Scan | Put)
                | (FAMILY_POLICY_STRIPE, Get | Put)
                | (FAMILY_IDEMPOTENCY, Get | Put)
                | (FAMILY_OUTBOX_EVENT, Put)
                | (FAMILY_OUTBOX_PARTITION_HEAD, Get | Put)
        ),
        // SEAM-03 INV-MD-02: (S4.19 T3, nv-stx5's conditions C1-C6 of 18 November 2026) its one bucket's 0x03 record and
        // 0x02 entry (point get, owner compare-and-set; `ScopeGate` pins the keys and narrows the put), that bucket's
        // policy stripes and its target's principal mirror (both PolicyStripe 0x05; `ScopeGate` pins which), the
        // namespace's 0x43 rows read only (the namespace.admin grant), the actor's own idempotency record and outbox
        // partition 0; no range read but the 0x43 one, no delete, no new family
        // (S4.19 PR-B, nv-stx8's SEAM-21 condition (5)) plus, read only: its bucket's UsageCounterShard 0x61 rows (point
        // get, pinned by `ScopeGate` to that bucket, and range read) for the level it moves, and the namespace's 0x03
        // and 0x61 range reads for the new owner's level when it has a finite allowance; no 0x61 write
        ScopePurpose::BucketOwnershipAdmin => matches!(
            (family, op),
            (FAMILY_BUCKET_RECORD | FAMILY_BUCKET_NAME_CATALOG, Get | Put)
                | (FAMILY_BUCKET_RECORD | FAMILY_USAGE_COUNTER_SHARD, Scan)
                | (FAMILY_USAGE_COUNTER_SHARD, Get)
                | (FAMILY_POLICY_STRIPE, Get | Put)
                | (FAMILY_NAMESPACE_ROLE_BINDING, Get | Scan)
                | (FAMILY_IDEMPOTENCY, Get | Put)
                | (FAMILY_OUTBOX_EVENT, Put)
                | (FAMILY_OUTBOX_PARTITION_HEAD, Get | Put)
        ),
        // SEAM-03 INV-MD-02: (B5-18 M1, nv-stx5's yes and conditions of 17 November 2026) exactly the seal
        // transaction's store calls: the T1 source rows (0x70) by range read, the audit-sealer cursor (0x72) by get and
        // compare-and-set, the T1 batches (0x90) by range read and insert; `ScopeGate` bounds every range to one
        // partition and pins every key. No 0x91, no delete, nothing else
        ScopePurpose::NamespaceAuditSeal => matches!(
            (family, op),
            (FAMILY_OUTBOX_EVENT, Scan)
                | (FAMILY_OUTBOX_CONSUMER, Get | Put)
                | (FAMILY_AUDIT_BATCH, Scan | Put)
        ),
        // SEAM-03 INV-MD-02: (S4.18 T2-1b) the namespace's own 0xB0 rows (kinds narrowed by `ScopeGate`), its
        // Destination 0x0E rows read only, the actor's idempotency record and outbox partition 0; no range read, no
        // delete
        // SEAM-03 INV-MD-02: (S4.18 T4-1b) the restore create and abort have the ticket's family set; `ScopeGate`
        // narrows the 0xB0 kinds to 0x06/0x0D (written) and 0x01/0x03/0x04 (read only)
        ScopePurpose::BackupTicket => matches!(
            (family, op),
            (FAMILY_BACKUP_RECORD, Get | Put)
                | (FAMILY_DESTINATION, Get)
                | (FAMILY_IDEMPOTENCY, Get | Put)
                | (FAMILY_OUTBOX_EVENT, Put)
                | (FAMILY_OUTBOX_PARTITION_HEAD, Get | Put)
        ),
        // SEAM-03 INV-MD-02: (S4.18 T4-3e, V7) plus the restore's own quota rows, which `ScopeGate` pins to its own
        // namespace's namespace scope (0x03 ‖ namespace_id): the kind-12 QuotaReservation 0x60 (point get, insert or
        // compare-and-set, delete, and the one bounded range read by anchor) and the dimension 0x0004 shard 0
        // UsageCounterShard 0x61 (point get, compare-and-set only); never a bucket-scope or another namespace's row
        ScopePurpose::RestoreAdmin => matches!(
            (family, op),
            (FAMILY_BACKUP_RECORD, Get | Put)
                | (FAMILY_DESTINATION, Get)
                | (FAMILY_IDEMPOTENCY, Get | Put)
                | (FAMILY_OUTBOX_EVENT, Put)
                | (FAMILY_OUTBOX_PARTITION_HEAD, Get | Put)
                | (FAMILY_QUOTA_RESERVATION, Get | Put | Delete | Scan)
                | (FAMILY_USAGE_COUNTER_SHARD, Get | Put)
        ),
        // SEAM-03 INV-MD-02: (S4.18 T4-3a) the staging scope's 0x30 rows: its restore's record and the namespace's head
        // (`ScopeGate` pins both keys, compare-and-set only) and outbox partition 0; no idempotency, no destination
        // (S4.18 T4-3e, V7) plus RestoreAdmin's own-namespace quota rows, for the verify true-up and a staging failure's
        // release
        ScopePurpose::RestoreStage => matches!(
            (family, op),
            (FAMILY_BACKUP_RECORD, Get | Put)
                | (FAMILY_OUTBOX_EVENT, Put)
                | (FAMILY_OUTBOX_PARTITION_HEAD, Get | Put)
                | (FAMILY_QUOTA_RESERVATION, Get | Put | Delete | Scan)
                | (FAMILY_USAGE_COUNTER_SHARD, Get | Put)
        ),
        // SEAM-03 INV-MD-02: (S4.18 T5-2, nv-stx5's purpose 56) the destination namespace's own ImportRecord 0xB0 rows
        // (kind narrowed by `ScopeGate`), its fence, Destination, bucket-name and bucket rows read only, the actor's
        // idempotency record and outbox partition 0; no range read, no delete
        ScopePurpose::ImportAdmit => matches!(
            (family, op),
            (FAMILY_BACKUP_RECORD, Get | Put)
                | (FAMILY_NAMESPACE_FENCE, Get)
                | (FAMILY_DESTINATION, Get)
                | (crate::authority::FAMILY_BUCKET_NAME_CATALOG, Get)
                | (FAMILY_BUCKET_RECORD, Get)
                | (FAMILY_IDEMPOTENCY, Get | Put)
                | (FAMILY_OUTBOX_EVENT, Put)
                | (FAMILY_OUTBOX_PARTITION_HEAD, Get | Put)
        ),
        // SEAM-03 INV-MD-02: (S2.7 task 3, nv-stx5's conditions 1-4) the bucket's binding rows and head row, its
        // BucketRecord read only, the mutation's own idempotency record and its outbox emit; `ScopeGate` narrows each
        // to the scope's bucket, actor and partition 0. (S3.5 (b)) A point get of one DestinationGrant 0x44 row of the
        // scope's own namespace, the output grant a create names; never range-read. (CT-AUZ-34, SEAM-16 owner's
        // claim-at-bind ruling) written only as the claim `ScopeGate::put` narrows it to: the unclaimed row this
        // transaction read, its binding field set, by compare-and-set
        // (CT-AUZ-34 1a, nv-stx7's live-grantee rule) And a point get of exactly its own actor's principal mirror (the
        // stripe-0 principal row of `0x05`), the claim's liveness read, pinned by `ScopeGate::binding_key`; never
        // another stripe.
        ScopePurpose::BindingAdmin => matches!(
            (family, op),
            (FAMILY_PLUGIN_BINDING, Get | Scan | Put | Delete)
                | (FAMILY_BUCKET_RECORD, Get)
                | (FAMILY_DESTINATION_GRANT, Get | Put)
                | (FAMILY_POLICY_STRIPE, Get)
                | (FAMILY_IDEMPOTENCY, Get | Put)
                | (FAMILY_OUTBOX_EVENT, Put)
                | (FAMILY_OUTBOX_PARTITION_HEAD, Get | Put)
        ),
        // SEAM-03 INV-MD-02: (S85, nv-stx5's ruling of 19 November 2026) the binding's own 0x85 rows by point get and
        // write (narrowed by `ScopeGate::put` to insert-if-absent or compare-and-set; no range read, no delete), and its
        // own 0x80 rows read only for the Active check; `ScopeGate` pins each key to the scope's binding and bucket
        ScopePurpose::BindingState => matches!(
            (family, op),
            (FAMILY_BINDING_STATE, Get | Put) | (FAMILY_PLUGIN_BINDING, Get | Scan)
        ),
        // SEAM-03 INV-MD-02: (q143 PR 3) the namespace's own BucketRecord 0x03 rows, point get and a compare-and-set
        // write (narrowed by `ScopeGate::put`), its bucket PolicyStripes (`profile_key` refuses a namespace stripe), and
        // the same idempotency record and outbox emit as NamespaceProfileAdmin; no range read, no delete
        ScopePurpose::BucketIntegrityAdmin => matches!(
            (family, op),
            (FAMILY_BUCKET_RECORD, Get | Put)
                | (FAMILY_POLICY_STRIPE, Put)
                | (FAMILY_IDEMPOTENCY, Get | Put)
                | (FAMILY_OUTBOX_EVENT, Put)
                | (FAMILY_OUTBOX_PARTITION_HEAD, Get | Put)
        ),
        // SEAM-03 INV-MD-02: (S4.10b2-1, purpose 59; nv-stx's condition 6) the namespace's own 0xC3 rows by exact key,
        // point get and a write `ScopeGate::put` narrows to insert-if-absent, and the record's T1 audit row (outbox
        // partition 0: event insert-if-absent, head compare-and-set), which `ScopeGate::put` admits only after this
        // transaction's 0xC3 insert; no scan, no delete, no other family. (S4.10b2-1b, the route's SEAM-20 replay) and
        // the scope's own actor's Idempotency 0x0B rows: point get, and an insert only after the 0xC3 insert
        ScopePurpose::SecurityDomainRegistrationAdmin => matches!(
            (family, op),
            (FAMILY_SECURITY_DOMAIN_REGISTRATION, Get | Put)
                | (FAMILY_IDEMPOTENCY, Get | Put)
                | (FAMILY_OUTBOX_EVENT, Put)
                | (FAMILY_OUTBOX_PARTITION_HEAD, Get | Put)
        ),
        _ => true,
    }
}

fn violation() -> MdError {
    NvStxError::builder(md::MD_SCOPE_VIOLATION).build()
}

/// One transaction's gate (module doc). Built at `begin` from the transaction's scope.
#[derive(Debug)]
pub struct ScopeGate {
    purpose: ScopePurpose,
    /// (S4.10 P2 (a)) `CredentialReset`: its tenant and its target principal, to which every key is pinned (boxed: the
    /// gate lives in every transaction future).
    reset_target: Option<Box<([u8; 16], [u8; 16])>>,
    /// The scope's own namespace key header (`key_format, 0x30, tenant, namespace`): under a grant purpose every key
    /// must be `header ‖ R::FAMILY ‖ …`, whatever its `RecordKey` impl claims.
    header: Vec<u8>,
    /// `LimitsAdmin` of a namespace target (S4.19 T1 slice 2, C5 (a)): `header` is then the scope's own namespace key
    /// header, under which both bounds of every range read must lie (`header ‖ R::FAMILY`); `false` for a tenant target,
    /// which range-reads nothing, and for every other purpose. (A flag, not a second copy of the header: the gate lives
    /// in every transaction future.)
    limits_namespace: bool,
    /// `FeedDelivery`: the encoded key bytes of the scope's own consumer's cursor rows, up to the partition (2 bytes).
    own_cursor: Option<Vec<u8>>,
    /// `FeedDelivery`: each own cursor row this transaction read, with its `acked_order` and revision (`None`: absent).
    cursors: Vec<(Vec<u8>, CursorSeen)>,
    /// Whether this transaction wrote (put or deleted) a row the gate admitted: a `FeedDelivery` commit writes its
    /// marker only then.
    wrote: bool,
    /// `SecurityDomainRegistrationAdmin` (S4.10b2-1): whether this transaction inserted a `0xC3` row; its outbox writes
    /// (the record's T1 audit row) are admitted only after it.
    sdr_inserted: bool,
    /// `SecurityDomainRegistrationAdmin` (S4.10b2-1b): the scope is the route's pre-KMS check (no `CommitId`, not
    /// self-marked), under which every write is refused.
    sdr_read_only: bool,
    /// `NamespaceProfileAdmin` (KMS 2e (ii-a2)): the key prefix of the scope's own actor's Idempotency `0x0B` rows
    /// (`header ‖ 0x0B ‖ actor_id`); `None` when the scope names no actor, so no `0x0B` row is reachable.
    profile_idem: Option<Vec<u8>>,
    /// `LimitsAdmin` (WP-D3-19 task 2): the encoded key of the grant's target document, the only key it may write.
    limits_target: Option<Vec<u8>>,
    /// `LimitsAdmin`: the encoded key of its tenant's document, the one other `0x09` key it may read.
    limits_parent: Option<Vec<u8>>,
    /// (S4.2-B) Whether the scope is a TENANT target's `LimitsAdmin` scope: only such a gate admits the AdminIdempotency
    /// `0x0B`, T2 audit `0x20`-`0x22`, System `0x06` and system-home `0x04` keys `family_admitted` lists for the purpose.
    limits_tenant: bool,
    /// (S4.19 T3 user grant) Whether the scope is a tenant USER target's `LimitsAdmin` scope (`TenantUser`): it admits
    /// its actor's AdminIdempotency `0x0B` rows, the T2 audit `0x20`-`0x22` keys of its tenant and its target user's
    /// Principal `0x04`, and no `0x09` document, System `0x06` row or system-home `0x04`.
    limits_user: bool,
    /// (S4.19 T3 user grant) A `LimitsAdmin` scope's target user (the TenantUser writer's or a namespace's user install):
    /// a user install writes only `0x61` shards of `scope_kind` `0x06` naming it, a kind-0x02 `0x62` instance, and one
    /// `limits.changed` `{0x06, user}`.
    limits_user_id: Option<[u8; 16]>,
    /// (S4.2-C) Whether the scope is a `SystemRoleBindingAdmin` scope ([`is_system_role_binding_admin`]): only such a
    /// gate admits a key under that purpose at all.
    system_grant: bool,
    /// (S3.6 slice 1a) Whether the scope is a `TenantCreate` scope of its exact shape ([`created_tenant`]): only such a
    /// gate admits a key under that purpose at all.
    tenant_create: bool,
    /// (S3.6 slice 1b) A `NamespaceCreate` scope of its exact shape ([`created_namespace`]); its exact keys are in
    /// `authz_exact` (the actor's system-home 0x04, the tenant's 0x01, the NamespaceOwnership 0x02, the new namespace's
    /// 0x0F, 0xC0 version 1 and namespace 0x05 stripes, and under 0x2E the tenant its name rows carry). `false`: no key
    /// at all under that purpose. A flag beside the others, not a field of its own: every transaction carries a gate,
    /// and the transaction-holding futures sit at clippy's `large_futures` bound.
    namespace_create: bool,
    /// `NamespaceProfileAdmin` (KMS 2e (ii-a2)) and a namespace target's `LimitsAdmin` (WP-D3-19 task 2): the exact
    /// administrative keys the owner check reads, each with its family: the scope's tenant's TenantRecord `0x01` and,
    /// when the scope names an actor, that actor's Principal `0x04` under the same tenant.
    profile_admin: Vec<(u8, Vec<u8>)>,
    /// `BindingAdmin` (S2.7 task 3): the key prefix of the scope's bucket's PluginBinding `0x80` rows, head row included
    /// (`header ‖ 0x80 ‖ bucket_id`), and the exact key of its BucketRecord `0x03`. (S85) `BindingState`: its binding's
    /// two key prefixes ([`state_prefixes`]). `None` for every other purpose.
    binding: Option<(Vec<u8>, Vec<u8>)>,
    /// `BindingAdmin` (nv-stx5's item 3): the scope tenant's TenantInstallation `0x07` key prefix
    /// (`01 20 01 ‖ tenant ‖ 07`); a key is admitted only as that prefix and one 16-byte `install_id`.
    installations: Option<Vec<u8>>,
    /// `BindingAdmin` (nv-stx5's condition 5): the scope's deadline, checked at every gate call; `None` for every other
    /// purpose (their transactions check the deadline as before). (S85) `BindingState` too.
    deadline: Option<nv_stx_errors::Deadline>,
    /// `ClusterBootstrap` under a grant that carries the latched tenant (P9 9b-3): that tenant's administrative header
    /// (`01 20 01 ‖ tenant`), the one header its TenantRecord `0x01` and root Principal `0x04` keys may have.
    boot_tenant_header: Option<Vec<u8>>,
    /// `RoleBindingAdmin` (S4.7 slice 5): each `0x43` row this transaction point-read, with its value and revision
    /// (`None`: absent), the base a revoke's compare-and-set must move from.
    bindings: Vec<(Vec<u8>, BindingSeen)>,
    /// `BindingAdmin` (CT-AUZ-34 claim at bind): each DestinationGrant `0x44` row this transaction point-read, with its
    /// value and revision (`None`: absent), the base a claim's compare-and-set must move from.
    grant_rows: Vec<(Vec<u8>, GrantSeen)>,
    /// `NamespaceAuthzRead` (S4.21): the exact point-get keys besides the `0x43` rows, each with its family: the
    /// namespace's NsPolicy stripe 0, and the subject's Principal `0x04` under the scope's tenant and under the system
    /// home. `RoleBindingRead` (S5.8 slice 1): the subject's Principal `0x04` at the system home.
    authz_exact: Vec<(u8, Vec<u8>)>,
    /// `BackupTicket` (S4.18 T2-1b; owner ruling of 17 November 2026): each BackupRecord `0xB0` row this transaction
    /// point-read, with its revision (`None`: absent), the only revision a write of that row may expect.
    ticket_rows: Vec<(Vec<u8>, Option<u64>)>,
    /// (S4.19 PR-A) A namespace target's `LimitsAdmin`: the key prefix of its own tenant's Principal `0x04` rows
    /// (`01 20 01 tenant 04`), so `/usage` resolves a bucket owner of that tenant by one exact point get (prefix and
    /// one 16-byte ID); `None` under every other scope.
    usage_owner_prefix: Option<Vec<u8>>,
    /// `ClusterSessionRevoke` (S4.21 cluster logout): each Session `0x28` row this transaction point-read, with its value
    /// and revision (`None`: absent or not decodable), the base the revoke's compare-and-set must move from.
    sessions: Vec<(Vec<u8>, SessionSeen)>,
    /// Whether the scope is the system administrative scope (Administrative, no tenant, no namespace): the only scope a
    /// `ClusterSessionRevoke` gate admits a key under (S4.21), whatever scope a test double built.
    system_admin: bool,
    /// `LbAdapter` (S4.20 slice 1): the scope's own producer, the acceptance rule's recorded ProducerId (`None`: a
    /// scope with no producer, which reaches no `0x0B` row).
    meter_producer: Option<[u8; 16]>,
    /// `LbAdapter` (S4.21 task 5): each own `0x0B` row this transaction point-read, with its body (`None`: absent or
    /// not decodable), the base the retention bound's guarded delete must match.
    meter_rows: Vec<(Vec<u8>, Option<IdempotencyRecord>)>,
    /// `LbAdapter` (S4.21 task 5): the key of the own producer's meter `0x0B` row this transaction inserted, if any:
    /// a delete is admitted only beside that insert (the Committed path of an append).
    meter_inserted: Option<Vec<u8>>,
    /// `ProviderOwnedRecords` (S4.20 P1b-1): the scope's own tenant administrative header (`01 20 01 ‖ tenant`), the
    /// families its table row lists and its own namespace; `None` under every other purpose. Boxed behind one pointer,
    /// so every gate (and each transaction future holding one) grows by 8 bytes only (clippy large_futures).
    owned: Option<Box<OwnedRows>>,
    /// `OutboxConsumerRegister` (S4.20 P1b-2a): the scope's own consumer, the one a registered row's value must name;
    /// `None` under every other purpose.
    register_consumer: Option<Box<str>>,
    /// `JobRequestedMint` (S3.9 slice 5b B2): the exact keys of its pinned rows besides the owner check's (`0x01`,
    /// `0x04` and its Session `0x28`), each with its family: the Job `0x82`, DestinationGrant `0x44` and the event's
    /// dedupe marker `0x0B`.
    mint_exact: Vec<(u8, Vec<u8>)>,
    /// `JobRequestedMint`: the event's exact OutboxEvent `0x70` key, the only `0x70` row it may point-get.
    mint_event: Option<Vec<u8>>,
    /// `BucketOwnershipAdmin` (S4.19 T3): the exact keys it may name besides the owner check's, built from the
    /// verified scope alone, and the rows it read. Boxed: every other gate carries one pointer (clippy
    /// `large_futures` on the futures that hold several gates).
    ownership: Option<Box<OwnershipKeys>>,
    /// (S4.19 T3) A `BudgetGrantAdmin` gate's key, expect and range pins (boxed: every transaction carries a gate);
    /// `None` for every other purpose.
    budget: Option<Box<budget::BudgetGate>>,
    /// (S4.19 T3) Whether the scope is a namespace target's `LimitsAdmin` scope: then the namespace of its `header` is
    /// the one namespace whose `0x61` shards (`scope_kind` `0x03`) it may read and write.
    limits_ns: bool,
    /// (S4.19 T3 follow-up) A namespace target's `LimitsAdmin`: whether this transaction wrote its GrantInstance `0x62`
    /// (an install or change): only then may it append `limits.changed`.
    limits_installed: bool,
    /// (S4.19 T3 follow-up) Whether this transaction appended its one `limits.changed`.
    limits_emitted: bool,
    /// `FeedDelivery` (S3.7 task 4a): what the transaction's job step read and wrote toward its one audit event,
    /// allocated on first use (boxed so every other purpose's gate, and each transaction future holding one, stays
    /// its old size; `None` reads as nothing read or written).
    feed_audit: Option<Box<FeedAudit>>,
    /// `ProtectionAudit` (S4.32 S6r PR C): whether this transaction already inserted its one event and moved partition
    /// 0's head (each at most once), and the head it read; allocated on first use (boxed, as `feed_audit`: every other
    /// purpose's gate, and each transaction future holding one, stays its size; `None` reads as nothing read or written).
    rows_lost: Option<Box<RowsLostWrites>>,
    /// (S3.6 slice 3) A grant-built add-credential `PrincipalAdmin` scope
    /// ([`MetadataScope::tenant_user_credential_principal`]): the exact key of its one principal's mirror (PolicyStripe
    /// `0x05`, `scope_kind` `0x03`, stripe 0) under its own namespace, the one PolicyStripe key it may point-get, and
    /// (S2.x-M2) the root backfill's state ([`CredentialArm`]). `Some` marks the gate as that scope's
    /// ([`ScopeGate::principal_admin_credential`]); `None` for every other (boxed, as `feed_audit`).
    credential_mirror: Option<Box<CredentialArm>>,
    /// (S4.18 T5-1b) Whether the scope is an export-read scope ([`OP_EXPORT_READ`]): then the gate admits no mutation
    /// at all (put, insert-if-absent, compare-and-set, delete, outbox append, idempotency write, marker) and no
    /// untyped locking call, whatever its purpose's table says.
    export_read: bool,
    /// (S3.6 slice 4) A grant-built revoke-credential `PrincipalAdmin` scope
    /// ([`MetadataScope::tenant_user_credential_revoke`]): its three exact keys and its two writes. `Some` marks the gate
    /// as that scope's ([`ScopeGate::principal_admin_revoke`]); `None` for every other (boxed, as `feed_audit`).
    credential_revoke: Option<Box<RevokeArm>>,
    /// (S3.6 MAJOR, tenancy) A grant-built create-user `PrincipalAdmin` scope
    /// ([`MetadataScope::tenant_user_created_principal`]): the exact key of its new principal's Principal `0x04`, homed
    /// in its own tenant, the one administrative row it may write ([`ScopeGate::inserts_user_principal`]). `None` for
    /// every other scope (boxed, as `feed_audit`).
    user_principal: Option<Box<UserPrincipalArm>>,
    /// (S4.10a) A `BucketAdmin` scope of CreateBucket ([`OP_CREATE_BUCKET`]): the one scope that may write a
    /// BucketEncryptionProfile `0xC1` row, and only insert-if-absent ([`ScopeGate::put`]).
    bucket_create: bool,
    /// (S4.18 T4-3a) A `RestoreStage` scope's pins: its restore's `0x31` header and the exact keys of its RestoreRecord
    /// and its namespace's RestoreHead. `None` for every other scope (boxed, as `feed_audit`).
    stage: Option<Box<StagePins>>,
}

/// (S4.18 T4-3a) What a `RestoreStage` gate pins (ruling Q2): every `0x31` key and range under `header`
/// (`01 31 tenant namespace restore`), and the only two `0xB0` keys it reaches.
#[derive(Debug)]
struct StagePins {
    header: Vec<u8>,
    record: Vec<u8>,
    head: Vec<u8>,
}

/// (S3.6 slice 3; S2.x-M2) The add-credential arm's keys, each built by the codec under the verified scope from the
/// grant alone, and what the transaction read toward the one root-mirror backfill ([`backfills_root_mirror`]).
#[derive(Debug)]
struct CredentialArm {
    /// The grant principal's mirror key (stripe 0) under the scope's own namespace.
    mirror: Vec<u8>,
    /// The scope's own tenant's TenantRecord `0x01` key, `01 20 01 ‖ tenant ‖ 01`.
    tenant_record: Vec<u8>,
    /// The grant's principal and the scope's tenant: the only mirror value a backfill may insert names them.
    principal: nv_stx_types::id::PrincipalId,
    tenant: nv_stx_types::id::TenantId,
    /// The last read of `tenant_record` answered an Active tenant whose `root_principal` is `principal`.
    root_read: bool,
    /// The last read of `mirror` answered absent.
    mirror_absent: bool,
    /// The one backfill insert is staged (at most once per transaction).
    backfilled: bool,
}

/// (S3.6 MAJOR, tenancy) The create-user arm: its new principal's Principal `0x04` key, built by the codec under the
/// verified scope from the grant alone (home `Tenant(scope tenant)`), the one value it may insert there, and whether
/// this transaction already inserted it.
#[derive(Debug)]
struct UserPrincipalArm {
    /// `01 20 01 ‖ tenant ‖ 04 ‖ principal`.
    key: Vec<u8>,
    /// The scope's tenant and the grant's principal: the only body the insert may carry is
    /// [`crate::records::tenant_create::local_user_principal`] of them.
    tenant: nv_stx_types::id::TenantId,
    principal: nv_stx_types::id::PrincipalId,
    /// The one insert was queued in this transaction.
    inserted: bool,
}

/// (S3.6 slice 4; SEAM-03 owner nv-stx's ruling 14a Q2) The revoke-credential arm's keys, each built by the codec under
/// the verified scope from the grant alone, and what the transaction did with them.
#[derive(Debug)]
struct RevokeArm {
    /// The scope's own namespace: the `0x08` key is built under it once the `0x45` named its access key ID.
    ns: nv_stx_types::NamespaceScope,
    /// The S3CredentialById `0x45` key of the grant's credential.
    by_id: Vec<u8>,
    /// The grant principal's mirror key at stripe 0.
    mirror: Vec<u8>,
    /// The S3Credential `0x08` key at the access key ID the `0x45` read named (`None` before that read, or when it
    /// answered absent or undecodable: no `0x08` is reachable then).
    credential: Option<Vec<u8>>,
    /// That `0x08` row as this transaction point-read it, with its revision: the base its one compare-and-set must
    /// move from (`None` before the read, or absent or undecodable).
    seen: Option<(S3CredentialBody, u64)>,
    /// Whether the one `0x08` compare-and-set was admitted (a second is refused).
    written: bool,
    /// (nv-stx's 14d A1) The `0x45` row as this transaction point-read it, with its revision: its one R18 re-put must
    /// carry this body byte for byte, at this revision (`None` before the read, or absent or undecodable).
    by_id_seen: Option<(S3CredentialById, u64)>,
    /// Whether the one `0x45` re-put was admitted (a second is refused).
    by_id_written: bool,
}

/// `ProviderOwnedRecords` (S4.20 P1b-1): what [`ScopeGate`] checks a provider-owned key against.
#[derive(Debug)]
struct OwnedRows {
    /// The scope's own tenant administrative header (`01 20 01 ‖ tenant`).
    header: Vec<u8>,
    /// (S4.20 P3 prerequisite) The system administrative header (`01 20 00`): a system-scope family's rows only.
    system_header: Vec<u8>,
    /// The families the scope's table row lists.
    families: Vec<u8>,
    /// The scope's own namespace.
    namespace: [u8; 16],
    /// (S4.20 P5a) The scope's own tenant (its `header`'s), for the one BillingSystem row a tick commit may read.
    tenant: [u8; 16],
}

/// `FeedDelivery` (S3.7 task 4a): a transaction's job step and its one `ext.job.finished` audit event.
#[derive(Debug, Default)]
struct FeedAudit {
    /// Each Job `0x82` row this transaction point-read, with its state code (`None`: absent or not decodable), the
    /// base a terminal move is judged from.
    jobs_read: Vec<(Vec<u8>, Option<u32>)>,
    /// The JobId of the `0x82` row this transaction moved from a state read as non-terminal to a terminal one
    /// (succeeded, dead-letter, cancelled), if any.
    job_ended: Option<Vec<u8>>,
    /// The JobId the `ext.job.finished` event this transaction inserted names, if any.
    job_audited: Option<Vec<u8>>,
    /// Whether this transaction moved outbox partition 0's head.
    head_moved: bool,
}

/// `ProtectionAudit` (S4.32 S6r PR C): the transaction's two writes, each admitted once, and the head read they move
/// from.
#[derive(Clone, Copy, Debug, Default)]
struct RowsLostWrites {
    /// The one `top.protection.rows_lost` event was inserted.
    event: bool,
    /// Partition 0's head was moved.
    head: bool,
    /// (nv-stx-6e's L1) Partition 0's head as this transaction point-read it: `Some(Some((next_order, revision)))`,
    /// an absent head as `(1, None)` (the order `emit` starts it at); `Some(None)` for a row that fails its codec;
    /// `None` before the read. The one head move is judged from it.
    head_read: Option<Option<(u64, Option<u64>)>>,
}

/// The keys a `BucketOwnershipAdmin` scope may name (S4.19 T3): its bucket's `0x03`, its bucket's policy stripes (the
/// stripe key less its two stripe bytes) and its target's principal mirror; and the bucket and target it moves to.
#[derive(Debug)]
struct OwnershipKeys {
    record: Vec<u8>,
    stripe_prefix: Vec<u8>,
    /// (S4.19 PR-B) Its bucket's UsageCounterShard `0x61` key less its dimension and shard (`... 61 04 bucket`).
    shard_prefix: Vec<u8>,
    mirror: Vec<u8>,
    bucket: [u8; 16],
    target: [u8; 16],
    /// Each `0x03` / `0x02` row this transaction point-read, with its encoded body and revision (`None`: absent), the
    /// base an owner compare-and-set must move from.
    rows: Vec<(Vec<u8>, OwnedSeen)>,
}

/// A `0x03` or `0x02` row as this transaction read it: its encoded body and revision, `None` when absent.
type OwnedSeen = Option<(Vec<u8>, u64)>;

/// (S4.19 T3) The BudgetGrantAdmin pins.
mod budget;

/// A `0x28` row a revoke read: its value and revision (`None`: absent).
type SessionSeen = Option<(ClusterSessionRecord, u64)>;

/// (S85) A `BindingState` gate's two key prefixes, kept in the gate's `binding` pair (no new field: a gate is held
/// across many awaits): `header ‖ 0x80 ‖ bucket_id ‖ binding_id` (the binding's own generations in its bucket; less its
/// last 16 bytes, the bucket's `0x80` prefix, a range read's outer bound) and `header ‖ 0x85 ‖ binding_id` (the
/// binding's own state rows). `None` for any other purpose or a scope without a bucket or binding (no product
/// constructor builds one), which then reaches no row. Each is built from the verified scope alone.
fn state_prefixes(scope: &MetadataScope, header: &[u8]) -> Option<(Vec<u8>, Vec<u8>)> {
    let (bucket, binding) = (scope.binding_bucket()?, scope.state_binding()?);
    if scope.purpose() != ScopePurpose::BindingState || header.is_empty() {
        return None;
    }
    let mut own = header.to_vec();
    own.push(FAMILY_PLUGIN_BINDING);
    own.extend_from_slice(bucket.as_bytes());
    own.extend_from_slice(binding.as_bytes());
    let mut state = header.to_vec();
    state.push(FAMILY_BINDING_STATE);
    state.extend_from_slice(binding.as_bytes());
    Some((own, state))
}

/// Whether `key` of `family` is one of a `BindingState` gate's binding's own rows ([`state_prefixes`]): under its
/// prefix, with a tuple after it.
fn state_owns(prefixes: &(Vec<u8>, Vec<u8>), family: u8, key: &[u8]) -> bool {
    let p = match family {
        FAMILY_PLUGIN_BINDING => &prefixes.0,
        FAMILY_BINDING_STATE => &prefixes.1,
        _ => return false,
    };
    key.len() > p.len() && key.starts_with(p)
}

/// An administrative key header (`01 20 scope [tenant]`): a family key under `scope` less its family byte.
/// (S4.19 T1 slice 5, purpose 44) Whether `key` is exactly one tenant's TenantRecord `0x01` key: the header proves a
/// tenant administrative scope and family `0x01`, and the key is byte for byte that tenant's `0x01` key, so no tuple,
/// suffix or other family follows.
fn exact_tenant_record_key(key: &[u8]) -> bool {
    let Ok((h, _)) = crate::key::read_header(key) else {
        return false;
    };
    let Some(AdminScope::Tenant(t)) = h.admin_scope else {
        return false;
    };
    h.domain == DomainClass::Administrative
        && h.family == FAMILY_TENANT_RECORD
        && h.record_family == FAMILY_TENANT_RECORD
        && crate::key::KeyBuf::administrative(AdminScope::Tenant(t), FAMILY_TENANT_RECORD)
            .and_then(|k| k.finish())
            .is_ok_and(|k| k.as_slice() == key)
}

fn admin_header(scope: AdminScope) -> Result<Vec<u8>, MdError> {
    let mut k = crate::key::KeyBuf::administrative(scope, FAMILY_CLUSTER_BOOTSTRAP)?.finish()?;
    k.pop();
    Ok(k)
}

/// SEAM-21 §3.3 `scope_kind` Bucket, Namespace and (S4.19 T3 user grant) PrincipalInNamespace, the first tuple byte of
/// a UsageCounterShard `0x61` key (the one code table, [`crate::records::scope_kind`]).
const QUOTA_SCOPE_BUCKET: u8 = crate::records::scope_kind::SCOPE_KIND_BUCKET;
const QUOTA_SCOPE_NAMESPACE: u8 = crate::records::scope_kind::SCOPE_KIND_NAMESPACE;
const QUOTA_SCOPE_PRINCIPAL_IN_NAMESPACE: u8 =
    crate::records::scope_kind::SCOPE_KIND_PRINCIPAL_IN_NAMESPACE;
/// (S4.18 T4-3e) The `(dimension, shard)` tail of the one UsageCounterShard a restore scope reaches: `logical_total_bytes`
/// (`0x0004`), shard 0 (SEAM-21 V7 shape).
const RESTORE_QUOTA_SHARD: [u8; 4] = [0x00, 0x04, 0x00, 0x00];
/// The GrantInstance `0x62` key's first tuple byte per install target: a namespace's NamespaceGrant (0x01), a user's
/// PrincipalNamespaceGrant (0x02).
const INSTANCE_KIND_NAMESPACE: u8 = 0x01;
const INSTANCE_KIND_PRINCIPAL_NAMESPACE: u8 = 0x02;

/// The `NamespaceProfileAdmin` outbox partition: the namespace-level partition 0 (`OutboxEventDraft::partition`).
const PROFILE_PARTITION: [u8; 2] = 0u16.to_be_bytes();

/// A `0x43` row as this transaction read it: its body and revision, `None` when absent.
type BindingSeen = Option<(NamespaceRoleBinding, u64)>;

/// (CT-AUZ-34) A DestinationGrant `0x44` row a `BindingAdmin` gate point-read, with its revision; `None`: absent.
type GrantSeen = Option<(crate::records::destination_grant::DestinationGrant, u64)>;

/// A cursor row as this transaction read it: its `acked_order` and revision, `None` when absent.
type CursorSeen = Option<(u64, u64)>;

impl ScopeGate {
    /// The gate of a transaction under `scope`.
    ///
    /// # Errors
    /// `MD_SCOPE_VIOLATION` for a `FeedDelivery` scope without a consumer (no product constructor builds one), and (S4.12b
    /// part (b)) for a `ParityScrub` scope whose operation is not a scrub's or a scrub operation under another purpose;
    /// the key codec's errors.
    pub fn new(scope: &MetadataScope) -> Result<Self, MdError> {
        // SEAM-14 INV-AUZ-13: (B5-18 M1, nv-stx7's condition 3) the purpose and the operation are paired both ways:
        // NamespaceAuditSeal opens only for an audit-seal scope, and an audit-seal scope opens no other purpose
        let sealing = scope.purpose() == ScopePurpose::NamespaceAuditSeal;
        if sealing != (scope.operation() == Some(OP_AUDIT_SEAL)) {
            return Err(violation());
        }
        // (S2.7, nv-stx3's L1) an InstallationAdmin scope is always one tenant's: a tenantless one would take the
        // system audit header, so it is refused outright (only a test can build one)
        if scope.purpose() == ScopePurpose::InstallationAdmin && scope.tenant_id().is_none() {
            return Err(violation());
        }
        // SEAM-03 INV-MD-02: (S4.10 P2 (a)) a CredentialReset scope is always one tenant's Administrative scope with a
        // target and a self-marked commit: any other shape opens no transaction (only a test can build one)
        let reset_target = crate::authority::reset_target(scope)
            .map(|(t, p)| Box::new((*t.as_bytes(), *p.as_bytes())));
        if scope.purpose() == ScopePurpose::CredentialReset && reset_target.is_none() {
            return Err(violation());
        }
        // SEAM-03 INV-MD-02: (S4.19 T1 slice 3, nv-stx5's yes, 18 Nov, purpose 42, C2) a TenantInventoryRead scope is
        // always one tenant's Administrative scope: a tenantless one (it would reach the system home) or one of any
        // other shape opens no transaction (only a test can build one)
        if scope.purpose() == ScopePurpose::TenantInventoryRead
            && (scope.tenant_id().is_none()
                || scope.namespace_id().is_some()
                || scope.domain() != DomainClass::Administrative)
        {
            return Err(violation());
        }
        // SEAM-03 INV-MD-02: (S4.19 T1 slice 5, purpose 44) a SystemInventoryRead scope is always the System's
        // Administrative scope, no tenant and no namespace: any other shape opens no transaction (only a test builds one)
        if scope.purpose() == ScopePurpose::SystemInventoryRead
            && (scope.tenant_id().is_some()
                || scope.namespace_id().is_some()
                || scope.domain() != DomainClass::Administrative)
        {
            return Err(violation());
        }
        // SEAM-14 INV-AUZ-13: (S4.12b part (b), nv-stx7's condition 1) the purpose and the scrub operations are paired
        // both ways: ParityScrub opens only for OP_PARITY_SCRUB or OP_SCRUB_OPEN, and neither opens any other purpose
        let scrubbing = scope.purpose() == ScopePurpose::ParityScrub;
        let scrub_op = matches!(scope.operation(), Some(OP_PARITY_SCRUB | OP_SCRUB_OPEN));
        if scrubbing != scrub_op {
            return Err(violation());
        }
        // SEAM-14 INV-AUZ-13: (S4.18 T5-1b, nv-stx7's C3; SEAM-03 owner nv-stx's C1) an export-read scope opens only
        // the ObjectIo purpose, the GET engine's: a maintenance (GcPlanning) or any other purpose under it is refused
        // SEAM-03 INV-MD-02: (nv-stx's C1) its own pairing, never folded into the scrub operations'
        let export_read = scope.operation() == Some(OP_EXPORT_READ);
        if export_read && scope.purpose() != ScopePurpose::ObjectIo {
            return Err(violation());
        }
        // SEAM-03 INV-MD-02: (nv-stx's C3) and only as one namespace's data scope: tenant and namespace both set, the
        // namespace domain; an administrative, system or namespace-free shape opens nothing
        if export_read
            && (scope.domain() != DomainClass::Namespace
                || scope.tenant_id().is_none()
                || scope.namespace_id().is_none())
        {
            return Err(violation());
        }
        let own_cursor = match scope.purpose() {
            // SEAM-03 INV-MD-02: (B5-18 M1) the sealer's own cursor rows only, never another consumer's
            ScopePurpose::NamespaceAuditSeal => {
                let mut k = OutboxConsumerKey {
                    consumer_id: AUDIT_SEALER_CONSUMER.to_owned(),
                    partition: 0,
                }
                .encode(scope)?;
                // the partition is the key's last two bytes (u16): what is left names the consumer
                k.truncate(k.len().saturating_sub(2));
                Some(k)
            }
            // (S4.20 P1b-1) a provider's commit moves its own consumer's cursors as a feed page does; (P1b-2a) a
            // registration inserts its own consumer's absent rows
            ScopePurpose::FeedDelivery
            | ScopePurpose::ProviderOwnedRecords
            | ScopePurpose::OutboxConsumerRegister => {
                let consumer = scope.delivery_consumer().ok_or_else(violation)?;
                let mut k = OutboxConsumerKey {
                    consumer_id: consumer.to_owned(),
                    partition: 0,
                }
                .encode(scope)?;
                // the partition is the key's last two bytes (u16): what is left names the consumer
                k.truncate(k.len().saturating_sub(2));
                Some(k)
            }
            _ => None,
        };
        let (t, n) = (scope.tenant_id(), scope.namespace_id());
        let header = match (t, n) {
            // (S1.18 (C)) the scope's own Administrative header, `01 20 00` (system) or `01 20 01 ‖ tenant`: the
            // audit families' keys less their family byte; an audit scope that is not Administrative and
            // namespace-free gets none, so every key and range it names is refused
            _ if is_admin_audit(scope.purpose()) => match admin_scope_of(scope) {
                Ok(a) => {
                    let mut k = crate::key::KeyBuf::administrative(a, FAMILY_ADMIN_AUDIT_EVENT)?
                        .finish()?;
                    k.pop();
                    k
                }
                Err(_) => Vec::new(),
            },
            // (S3.6 slice 1b) the namespace create's system rows under `01 20 00` (its other rows are pinned exactly in
            // `namespace_create`); before the namespace arm, since it names a tenant and a namespace
            _ if created_namespace(scope).is_some() => admin_header(AdminScope::System)?,
            (Some(t), Some(n)) => ScopeHeader::namespace(t.as_bytes(), n.as_bytes())?
                .as_bytes()
                .to_vec(),
            // (P9 9b-1) the system administrative header `01 20 00`: the latch key less its family byte; (9b-3) also
            // under the tenant-rows scope, for the latch re-read and TenantNameIndex 0x02
            (_, None) if scope.purpose() == ScopePurpose::ClusterBootstrap => {
                admin_header(AdminScope::System)?
            }
            // SEAM-03 INV-MD-02: (S4.19 T1 slice 3, nv-stx5's yes, 18 Nov, purpose 42, C2) the scope tenant's own
            // administrative header `01 20 01 tenant`, built from the verified scope: every 0x01 and 0x04 key and every
            // 0x04 range bound must sit under it
            (Some(t), None) if scope.purpose() == ScopePurpose::TenantInventoryRead => {
                admin_header(AdminScope::Tenant(*t.as_bytes()))?
            }
            // (S4.2-C) the System grant's header `01 20 00`; a scope that is not its exact shape gets none
            _ if is_system_role_binding_admin(scope) => admin_header(AdminScope::System)?,
            // (S3.6 slice 1a) the tenant create's system rows under `01 20 00` (its new tenant's 0x01 and root 0x04 are
            // pinned exactly in `authz_exact`); a scope that is not its exact shape gets none
            _ if created_tenant(scope).is_some() => admin_header(AdminScope::System)?,
            // SEAM-03 INV-MD-02: (S4.19 T1 slice 5, purpose 44) the System administrative header `01 20 00`: every 0x02
            // range bound must sit under it (the 0x01 point keys are checked by their exact shape)
            (None, None) if scope.purpose() == ScopePurpose::SystemInventoryRead => {
                admin_header(AdminScope::System)?
            }
            // (WP-D3-19 task 2) the tenant administrative header `01 20 01 tenant`
            (Some(t), None) if scope.purpose() == ScopePurpose::LimitsAdmin => {
                let mut k = crate::key::KeyBuf::administrative(
                    crate::key::AdminScope::Tenant(*t.as_bytes()),
                    FAMILY_LIMITS_CONFIG,
                )?
                .finish()?;
                k.pop();
                k
            }
            _ => Vec::new(),
        };
        // a scope the key codec refuses (no product constructor builds one) gets no target, so it writes nothing
        // SEAM-03 INV-MD-02: (S4.19 T3 user grant) a user target (the TenantUser writer or a user install) names no
        // LimitsConfig 0x09 document at all: the (namespace, principal) tuple has no 0x09 key on this base
        let user_target = scope.target_user().is_some();
        let limits_target = match (scope.purpose(), t) {
            (ScopePurpose::LimitsAdmin, _) if user_target => None,
            (ScopePurpose::LimitsAdmin, Some(t)) => match scope.limits_namespace() {
                Some(n) => LimitsConfigKey::namespace(n),
                None => LimitsConfigKey::tenant(t),
            }
            .encode(scope)
            .ok(),
            _ => None,
        };
        let limits_parent = match (scope.purpose(), t) {
            (ScopePurpose::LimitsAdmin, _) if user_target => None,
            (ScopePurpose::LimitsAdmin, Some(t)) => LimitsConfigKey::tenant(t).encode(scope).ok(),
            _ => None,
        };
        // (P9 9b-3) the latched tenant's administrative header `01 20 01 ‖ tenant`, for its 0x01 and its root's 0x04
        let boot_tenant_header = match (scope.purpose(), scope.tenant_id(), n) {
            (ScopePurpose::ClusterBootstrap, Some(t), None) => {
                Some(admin_header(AdminScope::Tenant(*t.as_bytes()))?)
            }
            _ => None,
        };
        let profile_idem = match (scope.purpose(), scope.profile_actor()) {
            // (S4.18 T2-1b) a ticket open's actor too
            (p, Some(actor))
                if (namespace_admin(p)
                    || matches!(
                        p,
                        ScopePurpose::BindingAdmin
                            | ScopePurpose::InstallationAdmin
                            | ScopePurpose::BackupTicket
                            // (S4.18 T4-1b) a restore create's or abort's actor too
                            | ScopePurpose::RestoreAdmin
                            | ScopePurpose::ImportAdmit
                            // (S4.10b2-1b) a key-domain registration's actor too
                            | ScopePurpose::SecurityDomainRegistrationAdmin
                            // (S4.20 P3) a provider ROUTE commit's actor (a tick scope has none)
                            | ScopePurpose::ProviderOwnedRecords
                    ))
                    && !header.is_empty() =>
            {
                let mut p = header.clone();
                // the namespace domain's Idempotency and the administrative AdminIdempotency share the tag 0x0B
                p.push(FAMILY_IDEMPOTENCY);
                p.extend_from_slice(actor.as_bytes());
                Some(p)
            }
            // (WP-D3-19 task 2) a namespace target's actor only; a tenant target has no namespace header; (S3.9
            // slice 5) a job request's actor only
            (ScopePurpose::LimitsAdmin | ScopePurpose::JobRequestAdmin, Some(actor))
                if n.is_some() && !header.is_empty() =>
            {
                let mut p = header.clone();
                p.push(FAMILY_IDEMPOTENCY);
                p.extend_from_slice(actor.as_bytes());
                Some(p)
            }
            // SEAM-03 INV-MD-02: (S4.2-B) a tenant target's own actor's AdminIdempotency 0x0B rows, under its tenant's
            // administrative header (the header above), never another actor's or another tenant's
            // (S4.19 T3 user grant) and a tenant user target's, under the same rule
            (ScopePurpose::LimitsAdmin, Some(actor))
                if (is_tenant_limits_admin(scope) || is_tenant_user_limits_admin(scope))
                    && !header.is_empty() =>
            {
                let mut p = header.clone();
                p.push(FAMILY_ADMIN_IDEMPOTENCY);
                p.extend_from_slice(actor.as_bytes());
                Some(p)
            }
            // SEAM-03 INV-MD-02: (S4.2-C) the System grant's own actor's AdminIdempotency 0x0B rows under the System
            // header, never another actor's
            (ScopePurpose::SystemRoleBindingAdmin, Some(actor))
                if is_system_role_binding_admin(scope) && !header.is_empty() =>
            {
                let mut p = header.clone();
                p.push(FAMILY_ADMIN_IDEMPOTENCY);
                p.extend_from_slice(actor.as_bytes());
                Some(p)
            }
            // SEAM-03 INV-MD-02: (S3.6 slice 1a) the tenant create's own actor's AdminIdempotency 0x0B rows under the
            // System header, never another actor's or the new tenant's
            (ScopePurpose::TenantCreate, Some(actor))
                if created_tenant(scope).is_some() && !header.is_empty() =>
            {
                let mut p = header.clone();
                p.push(FAMILY_ADMIN_IDEMPOTENCY);
                p.extend_from_slice(actor.as_bytes());
                Some(p)
            }
            // SEAM-03 INV-MD-02: (S3.6 slice 1b) the namespace create's own actor's AdminIdempotency 0x0B rows under the
            // System header, never another actor's, the tenant's or the new namespace's
            (ScopePurpose::NamespaceCreate, Some(actor))
                if created_namespace(scope).is_some() && !header.is_empty() =>
            {
                let mut p = header.clone();
                p.push(FAMILY_ADMIN_IDEMPOTENCY);
                p.extend_from_slice(actor.as_bytes());
                Some(p)
            }
            // SEAM-03 INV-MD-02: (S3.6 slice 2, nv-stx's M1 ruling (iii)) a grant-built tenant-user PrincipalAdmin scope's
            // own actor's AdminIdempotency 0x0B rows under its own tenant's administrative header (not its namespace
            // header), never another actor's or another tenant's; the S3 CreatePrincipal scope (no allow) gets none
            (ScopePurpose::PrincipalAdmin, Some(actor))
                if scope
                    .tenant_user_allow()
                    .is_some_and(|f| f.principal == *actor) =>
            {
                match t {
                    Some(t) => {
                        let mut p = admin_header(AdminScope::Tenant(*t.as_bytes()))?;
                        p.push(FAMILY_ADMIN_IDEMPOTENCY);
                        p.extend_from_slice(actor.as_bytes());
                        Some(p)
                    }
                    None => None,
                }
            }
            // SEAM-03 INV-MD-61: (S4.20 slice 1) an LbAdapter meter scope's own producer only, the acceptance rule's
            // recorded ProducerId; a scope with no producer reaches no 0x0B row
            (ScopePurpose::LbAdapter, _) => match scope.meter_producer() {
                Some(producer) if !header.is_empty() => {
                    let mut p = header.clone();
                    p.push(FAMILY_IDEMPOTENCY);
                    p.extend_from_slice(producer.as_bytes());
                    Some(p)
                }
                _ => None,
            },
            _ => None,
        };
        let mut profile_admin = Vec::new();
        // (S2.7 task 3 slice 1) an InstallationAdmin scope of any other shape (only a test builds one) pins no row: its
        // admin header is empty, so every key it names is refused
        let installation_shape = scope.purpose() != ScopePurpose::InstallationAdmin
            || (scope.domain() == DomainClass::Administrative && scope.namespace_id().is_none());
        // (WP-D3-19 task 2) every limits read and write runs the same owner check, for either target (XO ruling of 14
        // November 2026)
        // SEAM-03 INV-MD-02: (S4.19 T1 slice 3, nv-stx5's yes, 18 Nov, purpose 42, C3) the inventory read's owner check
        // pins the same two keys: its tenant's 0x01 and its actor's 0x04 under that tenant
        if let (p, Some(tenant), true) = (scope.purpose(), scope.tenant_id(), installation_shape)
            && (owner_checked(p)
                || p == ScopePurpose::InstallationAdmin
                || p == ScopePurpose::TenantInventoryRead)
        {
            profile_admin.push((
                FAMILY_TENANT_RECORD,
                TenantRecordKey { tenant }.encode(scope)?,
            ));
            // (S4.7 slice 5) a RoleBindingAdmin create also reads its subject's row, under the same tenant
            for principal in [scope.profile_actor(), scope.binding_subject()]
                .into_iter()
                .flatten()
            {
                let k = PrincipalKey {
                    home: Some(tenant),
                    principal: *principal,
                };
                profile_admin.push((FAMILY_PRINCIPAL, k.encode(scope)?));
            }
            // SEAM-03 INV-MD-02: (S4.19 T3 user grant) a TenantUser writer reads its target user's 0x04 homed in its own
            // tenant (the exact Get binding the grant to that principal), that one exact key
            if let Some(user) = scope
                .target_user()
                .filter(|_| is_tenant_user_limits_admin(scope))
            {
                let k = PrincipalKey {
                    home: Some(tenant),
                    principal: user,
                };
                profile_admin.push((FAMILY_PRINCIPAL, k.encode(scope)?));
            }
            // SEAM-03 INV-MD-02: (S4.2-B) a tenant target's role check reads its actor's 0x04 at the system home too,
            // that one exact key (SEAM-21 INV-ADM-19: the super administrator is a system-home principal)
            if let Some(actor) = scope
                .profile_actor()
                .filter(|_| is_tenant_limits_admin(scope))
            {
                let k = PrincipalKey {
                    home: None,
                    principal: *actor,
                };
                profile_admin.push((FAMILY_PRINCIPAL, k.encode(scope)?));
            }
        }
        // SEAM-03 INV-MD-02: (CT-AUZ-34 1a, nv-stx7's live-grantee rule) a BindingAdmin claim reads exactly its own
        // actor's principal mirror, built from the verified scope alone (`binding_key` admits that key only)
        if let (ScopePurpose::BindingAdmin, Some(actor)) = (scope.purpose(), scope.profile_actor())
            && !header.is_empty()
        {
            profile_admin.push((
                FAMILY_POLICY_STRIPE,
                PrincipalMirrorKey { principal: *actor }.encode(scope)?,
            ));
        }
        let binding = match (scope.purpose(), scope.binding_bucket()) {
            (ScopePurpose::BindingAdmin, Some(bucket)) if !header.is_empty() => {
                let mut p = header.clone();
                p.push(FAMILY_PLUGIN_BINDING);
                p.extend_from_slice(bucket.as_bytes());
                Some((p, BucketRecordKey { bucket: *bucket }.encode(scope)?))
            }
            // SEAM-03 INV-MD-02: (S85) the binding's own rows only, built from the verified scope alone
            (ScopePurpose::BindingState, _) => state_prefixes(scope, &header),
            _ => None,
        };
        let installations = match (scope.purpose(), scope.tenant_id()) {
            (ScopePurpose::BindingAdmin | ScopePurpose::InstallationAdmin, Some(t)) => Some(
                crate::key::KeyBuf::administrative(
                    AdminScope::Tenant(*t.as_bytes()),
                    FAMILY_TENANT_INSTALLATION,
                )?
                .finish()?,
            ),
            _ => None,
        };
        let deadline = matches!(
            scope.purpose(),
            ScopePurpose::BindingAdmin
                | ScopePurpose::InstallationAdmin
                | ScopePurpose::BindingState
        )
        .then(|| scope.deadline());
        // SEAM-03 INV-MD-02: (S4.19 PR-A, /usage owners[]) a namespace target's LimitsAdmin scope may point-get any
        // Principal 0x04 row homed in its own tenant, never another home; built from the verified scope alone
        let usage_owner_prefix = match (scope.purpose(), scope.tenant_id(), scope.profile_actor()) {
            (ScopePurpose::LimitsAdmin, Some(tenant), Some(actor)) if n.is_some() => {
                let mut k = PrincipalKey {
                    home: Some(tenant),
                    principal: *actor,
                }
                .encode(scope)?;
                k.truncate(k.len().saturating_sub(16));
                Some(k)
            }
            _ => None,
        };
        let mut authz_exact = Vec::new();
        if scope.purpose() == ScopePurpose::NamespaceAuthzRead {
            // SEAM-03 INV-MD-02: (S4.21, nv-stx5's item 3) every exact key is built from the verified scope alone
            authz_exact.push((
                FAMILY_POLICY_STRIPE,
                PolicyStripeKey {
                    scope: StripeScope::Namespace,
                    stripe: 0,
                }
                .encode(scope)?,
            ));
            let subject = scope.binding_subject().copied().ok_or_else(violation)?;
            for home in [scope.tenant_id(), None] {
                let k = PrincipalKey {
                    home,
                    principal: subject,
                };
                authz_exact.push((FAMILY_PRINCIPAL, k.encode(scope)?));
            }
            // SEAM-03 INV-MD-61: (S3.6 slice 1b) its own namespace's NamespaceOwnership 0x02, the scope's exact pair
            if let (Some(tenant), Some(namespace)) = (t, n) {
                authz_exact.push((
                    FAMILY_NAMESPACE_OWNERSHIP,
                    NamespaceOwnershipKey {
                        scope: nv_stx_types::NamespaceScope { tenant, namespace },
                    }
                    .encode(scope)?,
                ));
            }
        }
        if scope.purpose() == ScopePurpose::LbAdapter && n.is_some() {
            // SEAM-03 INV-MD-61: (S4.20 slice 1) the one stripe an emit's policy generation is read from, exactly
            authz_exact.push((
                FAMILY_POLICY_STRIPE,
                PolicyStripeKey {
                    scope: StripeScope::Namespace,
                    stripe: 0,
                }
                .encode(scope)?,
            ));
        }
        // SEAM-03 INV-MD-02: (S4.20 P1b-1) the provider's rows sit under its scope's own tenant header, in its table's
        // families, naming its own namespace; a scope of any other shape (no product constructor builds one) writes none
        // (P1b-3a) a provider's read reaches the same rows of its (provider, origin) row's families
        let owned = match (scope.purpose(), t, n) {
            (
                ScopePurpose::ProviderOwnedRecords | ScopePurpose::ProviderOwnedRead,
                Some(t),
                Some(n),
            ) if !scope.owned_families().is_empty() => Some(Box::new(OwnedRows {
                header: admin_header(AdminScope::Tenant(*t.as_bytes()))?,
                system_header: admin_header(AdminScope::System)?,
                families: scope.owned_families().to_vec(),
                namespace: *n.as_bytes(),
                tenant: *t.as_bytes(),
            })),
            _ => None,
        };
        let mut mint_exact = Vec::new();
        let mut mint_event = None;
        if scope.purpose() == ScopePurpose::JobRequestedMint {
            // SEAM-03 INV-MD-02: (S3.9 slice 5b B2, nv-stx5's ruling (1)) every key pinned when the scope was built
            // from the revalidated event; a scope without its pins reaches none
            let pins = *scope.job_mint().ok_or_else(violation)?;
            // (nv-stx5's ruling 1 of 19 November 2026) the requester's credential's Session 0x28, keyed only from the
            // revalidated event's binding, pinned by the owner check's exact-key mechanism beside its 0x01 and 0x04
            profile_admin.push((
                FAMILY_SESSION,
                ClusterSessionKey {
                    session_id: pins.session,
                }
                .encode(scope)?,
            ));
            mint_exact.push((FAMILY_JOB, JobKey { job: pins.job }.encode(scope)?));
            mint_exact.push((
                FAMILY_DESTINATION_GRANT,
                DestinationGrantKey { grant: pins.grant }.encode(scope)?,
            ));
            // (nv-stx5's ruling 2 of 19 November 2026) one marker per event, keyed by the event alone
            mint_exact.push((
                FAMILY_IDEMPOTENCY,
                job_mint_marker_key(&pins).encode(scope)?,
            ));
            mint_event = Some(pins.event.encode(scope)?);
        }
        if scope.purpose() == ScopePurpose::RoleBindingRead {
            // SEAM-03 INV-MD-02: (S5.8 slice 1, item 4 (c)) the subject's system-home 0x04, built from the verified scope
            let subject = scope.binding_subject().copied().ok_or_else(violation)?;
            let k = PrincipalKey {
                home: None,
                principal: subject,
            };
            authz_exact.push((FAMILY_PRINCIPAL, k.encode(scope)?));
        }
        // SEAM-03 INV-MD-02: (S4.19 T1 slice 2, C5 (a)) a namespace target's LimitsAdmin range reads stay under its own
        // namespace header, built above from the verified scope; a tenant target has none, so it range-reads nothing
        let limits_namespace = scope.purpose() == ScopePurpose::LimitsAdmin
            && t.is_some()
            && n.is_some()
            && !header.is_empty();
        // SEAM-03 INV-MD-02: (S5.8 slice 2, the 0x04 guard and nv-stx7's binding lock) exactly the grant principal's
        // system-home 0x04 and the decided System 0x06, built from the verified scope alone; a scope with no facts (no
        // product constructor builds one) gets neither, so it reaches no administrative row
        if scope.purpose() == ScopePurpose::IngressGroupsWrite
            && let Some(f) = scope.ingress_write()
        {
            let principal = PrincipalKey {
                home: None,
                principal: f.principal,
            };
            authz_exact.push((FAMILY_PRINCIPAL, principal.encode(scope)?));
            let binding = crate::authority::RoleBindingKey { binding: f.binding };
            authz_exact.push((FAMILY_ROLE_BINDING, binding.encode(scope)?));
        }
        // SEAM-03 INV-MD-02: (S3.6 slice 2, the M2 re-check) a grant-built tenant-user PrincipalAdmin scope: exactly its
        // allow's actor's system-home 0x04 and the deciding System 0x06, built from the verified scope alone; the S3
        // CreatePrincipal scope has no allow, so it gets neither and reaches no administrative row
        if scope.purpose() == ScopePurpose::PrincipalAdmin
            && let Some(f) = scope.tenant_user_allow()
        {
            let principal = PrincipalKey {
                home: None,
                principal: f.principal,
            };
            authz_exact.push((FAMILY_PRINCIPAL, principal.encode(scope)?));
            let binding = crate::authority::RoleBindingKey { binding: f.binding };
            authz_exact.push((FAMILY_ROLE_BINDING, binding.encode(scope)?));
        }
        if is_system_role_binding_admin(scope) {
            // SEAM-03 INV-MD-02: (S4.2-C) the actor's and the subject's system-home 0x04 and the first-grant marker,
            // each built from the verified scope alone
            for principal in [scope.profile_actor(), scope.binding_subject()]
                .into_iter()
                .flatten()
            {
                let k = PrincipalKey {
                    home: None,
                    principal: *principal,
                };
                authz_exact.push((FAMILY_PRINCIPAL, k.encode(scope)?));
            }
            authz_exact.push((
                FAMILY_SYSTEM_FIRST_GRANT,
                SystemFirstGrantKey.encode(scope)?,
            ));
        }
        // SEAM-03 INV-MD-02: (S4.19 T3) every key a transfer may name besides the owner check's, from the verified scope
        let ownership = match (
            scope.purpose(),
            scope.ownership_bucket(),
            scope.binding_subject(),
        ) {
            (ScopePurpose::BucketOwnershipAdmin, Some(bucket), Some(target)) => {
                let mut stripe_prefix = PolicyStripeKey {
                    scope: StripeScope::Bucket(*bucket),
                    stripe: 0,
                }
                .encode(scope)?;
                // the stripe number is the key's last two bytes (SEAM-03 §3.4.4)
                stripe_prefix.truncate(stripe_prefix.len().saturating_sub(2));
                let mut shard_prefix = UsageCounterShardKey::bucket(*bucket, 0, 0).encode(scope)?;
                // the dimension and the shard are the key's last four bytes (SEAM-03 §3.4.4)
                shard_prefix.truncate(shard_prefix.len().saturating_sub(4));
                Some(Box::new(OwnershipKeys {
                    record: BucketRecordKey { bucket: *bucket }.encode(scope)?,
                    stripe_prefix,
                    shard_prefix,
                    mirror: PrincipalMirrorKey { principal: *target }.encode(scope)?,
                    bucket: *bucket.as_bytes(),
                    target: *target.as_bytes(),
                    rows: Vec::new(),
                }))
            }
            (ScopePurpose::BucketOwnershipAdmin, ..) => return Err(violation()),
            _ => None,
        };
        if let (Some(tenant), Some(actor), Some(root)) = (
            created_tenant(scope),
            scope.profile_actor(),
            scope.binding_subject(),
        ) {
            // SEAM-03 INV-MD-02: (S3.6 slice 1a) the actor's system-home 0x04, the new tenant's 0x01 and its root's 0x04
            // under that tenant, each built from the verified scope alone
            for (home, principal) in [(None, actor), (Some(tenant), root)] {
                let k = PrincipalKey {
                    home,
                    principal: *principal,
                };
                authz_exact.push((FAMILY_PRINCIPAL, k.encode(scope)?));
            }
            authz_exact.push((
                FAMILY_TENANT_RECORD,
                TenantRecordKey { tenant }.encode(scope)?,
            ));
        }
        // SEAM-03 INV-MD-02: (S3.6 slice 1b) the namespace create's exact keys, each built from the verified scope alone:
        // the actor's system-home 0x04, the tenant's 0x01, the (tenant, namespace) NamespaceOwnership 0x02, and the new
        // namespace's fence 0x0F, profile 0xC0 version 1 and every namespace stripe 0x05 index (never a bucket's)
        // (the name-row entry under 0x2E holds the 16 tenant bytes its rows must carry, never a key)
        let namespace_create = match (created_namespace(scope), scope.profile_actor()) {
            (Some(ns), Some(actor)) => {
                authz_exact.push((
                    FAMILY_PRINCIPAL,
                    PrincipalKey {
                        home: None,
                        principal: *actor,
                    }
                    .encode(scope)?,
                ));
                authz_exact.push((
                    FAMILY_TENANT_RECORD,
                    TenantRecordKey { tenant: ns.tenant }.encode(scope)?,
                ));
                authz_exact.push((
                    FAMILY_NAMESPACE_OWNERSHIP,
                    NamespaceOwnershipKey { scope: ns }.encode(scope)?,
                ));
                authz_exact.push((FAMILY_NAMESPACE_FENCE, NamespaceFenceKey.encode(scope)?));
                authz_exact.push((
                    FAMILY_NAMESPACE_SECURITY_PROFILE,
                    NamespaceSecurityProfileKey { profile_version: 1 }.encode(scope)?,
                ));
                for stripe in 0..STRIPES {
                    authz_exact.push((
                        FAMILY_POLICY_STRIPE,
                        PolicyStripeKey {
                            scope: StripeScope::Namespace,
                            stripe,
                        }
                        .encode(scope)?,
                    ));
                }
                authz_exact.push((FAMILY_NAMESPACE_NAME_INDEX, ns.tenant.as_bytes().to_vec()));
                true
            }
            _ => false,
        };
        // SEAM-03 INV-MD-02: (S3.6 slice 3, nv-stx's Q2') an add-credential scope's one mirror key, built by the codec
        // under the verified scope from the grant's principal alone (stripe 0); every other scope gets none
        // (S2.x-M2) and its own tenant's TenantRecord key, the one administrative row the root backfill reads
        let credential_mirror = match (scope.purpose(), scope.tenant_user_credential_principal()) {
            (ScopePurpose::PrincipalAdmin, Some(principal)) => {
                let Some(tenant) = scope.tenant_id() else {
                    return Err(violation());
                };
                Some(Box::new(CredentialArm {
                    mirror: PrincipalMirrorKey { principal }.encode(scope)?,
                    tenant_record: TenantRecordKey { tenant }.encode(scope)?,
                    principal,
                    tenant,
                    root_read: false,
                    mirror_absent: false,
                    backfilled: false,
                }))
            }
            _ => None,
        };
        // SEAM-03 INV-MD-02: (S3.6 slice 4, nv-stx's 14a Q2) a revoke scope's 0x45 and mirror keys, built by the codec
        // under the verified scope from the grant's credential and principal alone; its 0x08 key is learned from the
        // 0x45 read. Every other scope gets none
        let credential_revoke = match (scope.purpose(), scope.tenant_user_credential_revoke()) {
            (ScopePurpose::PrincipalAdmin, Some((principal, credential))) => {
                let (Some(tenant), Some(namespace)) = (scope.tenant_id(), scope.namespace_id())
                else {
                    return Err(violation());
                };
                Some(Box::new(RevokeArm {
                    ns: nv_stx_types::NamespaceScope { tenant, namespace },
                    by_id: S3CredentialByIdKey { credential }.encode(scope)?,
                    mirror: PrincipalMirrorKey { principal }.encode(scope)?,
                    credential: None,
                    seen: None,
                    written: false,
                    by_id_seen: None,
                    by_id_written: false,
                }))
            }
            _ => None,
        };
        // SEAM-03 INV-MD-02: (S3.6 MAJOR, tenancy) a create-user scope's one Principal 0x04 key, built by the codec under
        // the verified scope from the grant's new principal alone, homed in the scope's own tenant; every other scope
        // gets none
        let user_principal = match (scope.purpose(), scope.tenant_user_created_principal()) {
            (ScopePurpose::PrincipalAdmin, Some(principal)) => {
                let Some(tenant) = scope.tenant_id() else {
                    return Err(violation());
                };
                Some(Box::new(UserPrincipalArm {
                    key: PrincipalKey {
                        home: Some(tenant),
                        principal,
                    }
                    .encode(scope)?,
                    tenant,
                    principal,
                    inserted: false,
                }))
            }
            _ => None,
        };
        // SEAM-03 INV-MD-02: (S4.18 T4-3a, ruling Q2) a staging scope's three pins, built by the codec under the verified
        // scope from its one restore: the 0x31 header, its RestoreRecord key and its namespace's RestoreHead key
        let stage = match (scope.purpose(), scope.stage_restore(), t, n) {
            (ScopePurpose::RestoreStage, Some(rd), Some(t), Some(n)) => {
                let mut header =
                    crate::key::KeyBuf::staging(t.as_bytes(), n.as_bytes(), rd.as_bytes(), 0)?
                        .finish()?;
                header.pop();
                Some(Box::new(StagePins {
                    header,
                    record: crate::authority::RestoreRecordKey { restore: *rd }.encode(scope)?,
                    head: crate::authority::RestoreHeadKey { namespace: n }.encode(scope)?,
                }))
            }
            // a RestoreStage scope without its restore reaches nothing
            _ => None,
        };
        Ok(Self {
            stage,
            namespace_create,
            purpose: scope.purpose(),
            reset_target,
            header,
            limits_namespace,
            own_cursor,
            cursors: Vec::new(),
            wrote: false,
            sdr_inserted: false,
            sdr_read_only: scope.purpose() == ScopePurpose::SecurityDomainRegistrationAdmin
                && scope.self_marked_commit().is_none(),
            profile_idem,
            limits_target,
            limits_parent,
            limits_tenant: is_tenant_limits_admin(scope),
            limits_user: is_tenant_user_limits_admin(scope),
            limits_user_id: (scope.purpose() == ScopePurpose::LimitsAdmin)
                .then(|| scope.target_user().map(|u| *u.as_bytes()))
                .flatten(),
            system_grant: is_system_role_binding_admin(scope),
            tenant_create: created_tenant(scope).is_some(),
            profile_admin,
            binding,
            installations,
            deadline,
            boot_tenant_header,
            bindings: Vec::new(),
            grant_rows: Vec::new(),
            authz_exact,
            ticket_rows: Vec::new(),
            usage_owner_prefix,
            sessions: Vec::new(),
            system_admin: scope.domain() == DomainClass::Administrative
                && t.is_none()
                && n.is_none(),
            meter_producer: (scope.purpose() == ScopePurpose::LbAdapter)
                .then(|| scope.meter_producer().map(|p| *p.as_bytes()))
                .flatten(),
            meter_rows: Vec::new(),
            meter_inserted: None,
            owned,
            register_consumer: (scope.purpose() == ScopePurpose::OutboxConsumerRegister)
                .then(|| scope.delivery_consumer().map(Box::from))
                .flatten(),
            mint_exact,
            mint_event,
            ownership,
            budget: (scope.purpose() == ScopePurpose::BudgetGrantAdmin)
                .then(|| Box::new(budget::BudgetGate::new(scope))),
            // only a namespace target's own scope: the shard's namespace is the scope's header namespace
            limits_ns: scope.purpose() == ScopePurpose::LimitsAdmin
                && scope.limits_namespace().is_some()
                && scope.limits_namespace() == n,
            limits_installed: false,
            limits_emitted: false,
            feed_audit: None,
            rows_lost: None,
            credential_mirror,
            export_read,
            credential_revoke,
            user_principal,
            bucket_create: scope.purpose() == ScopePurpose::BucketAdmin
                && scope.operation() == Some(OP_CREATE_BUCKET),
        })
    }

    /// (S4.18 T5-1b) Before a transaction opens under this gate's scope with `opts`: an export-read scope
    /// ([`OP_EXPORT_READ`]) opens only a read-only transaction (optimistic, no mutation, no write bytes). Every other
    /// scope is admitted unchanged.
    ///
    /// # Errors
    /// `MD_SCOPE_VIOLATION` for a pessimistic transaction, or one that declares any mutation or write bytes, under an
    /// export-read scope.
    // SEAM-03 INV-MD-02: (SEAM-03 owner nv-stx's C2) read-only at open: no write or pessimistic transaction exists under
    // an export-read scope, so no lock is taken and nothing is buffered under it
    pub fn admit_txn(&self, opts: &crate::authority::TxnOptions) -> Result<(), MdError> {
        if self.export_read
            && (opts.mode != crate::authority::TxnMode::Optimistic
                || opts.max_mutations != 0
                || opts.max_write_bytes != 0)
        {
            return Err(violation());
        }
        Ok(())
    }

    /// (S4.18 T5-1b) Refuses every mutation under an export-read scope.
    // SEAM-03 INV-MD-02: (SEAM-03 owner nv-stx's C2; SEAM-14 owner nv-stx7's C3) op-level read-only: a put,
    // insert-if-absent, compare-and-set, delete, outbox append, idempotency write or marker under OP_EXPORT_READ is
    // MD_SCOPE_VIOLATION, even inside a read-only transaction
    fn refuse_export_write(&self) -> Result<(), MdError> {
        if self.export_read {
            return Err(violation());
        }
        Ok(())
    }

    /// Under `NamespaceProfileAdmin` or `LimitsAdmin`, whether `key` of administrative `family` is exactly one of the
    /// owner check's keys (`None` for any other family: not an administrative read of this purpose).
    fn profile_admin_key(&self, family: u8, key: &[u8]) -> Option<bool> {
        // (S3.9 slice 5b B2) a mint's Session 0x28 is one more exact key of the same mechanism
        let session = family == FAMILY_SESSION && self.purpose == ScopePurpose::JobRequestedMint;
        ((owner_checked(self.purpose) || self.purpose == ScopePurpose::InstallationAdmin)
            && (matches!(family, FAMILY_TENANT_RECORD | FAMILY_PRINCIPAL) || session))
            .then(|| {
                self.profile_admin
                .iter()
                .any(|(f, k)| *f == family && k.as_slice() == key)
                // SEAM-03 INV-MD-02: (S4.19 PR-A) a /usage owner's row: its own tenant's prefix and one ID, no
                // trailing byte
                || (family == FAMILY_PRINCIPAL
                    && self.usage_owner_prefix.as_ref().is_some_and(|p| {
                        key.len() == p.len().saturating_add(16) && key.starts_with(p)
                    }))
            })
    }

    /// Under `NamespaceProfileAdmin` or `LimitsAdmin`: `key` (of `family`, already checked to be this scope's) is one
    /// the scope may name: any `0xC0` row (profile) or its target's or tenant's `0x09` document (limits, narrowed by
    /// [`Self::own_key`]); a `0x0B` row of its own actor; outbox partition 0's head, or an event in it; (limits only) a
    /// `0x03` bucket record or `0x61` usage counter of its namespace.
    fn profile_key(&self, family: u8, key: &[u8]) -> Result<(), MdError> {
        if ticketed(self.purpose) {
            return self.ticket_key(family, key, false);
        }
        if self.purpose == ScopePurpose::ImportAdmit {
            return self.import_key(family, key, false);
        }
        if self.purpose == ScopePurpose::BindingAdmin {
            return self.binding_key(family, key);
        }
        if self.purpose == ScopePurpose::SecurityDomainRegistrationAdmin {
            // `own_key` already pinned the key to the scope's own namespace header and family
            let tail = key
                .get(self.header.len().saturating_add(1)..)
                .unwrap_or_default();
            let ok = match family {
                // SEAM-03 INV-MD-02: (S4.10b2-1, nv-stx's condition 6) one exact 0xC3 key: a 16-byte security domain,
                // never a prefix or a widened key
                FAMILY_SECURITY_DOMAIN_REGISTRATION => tail.len() == 16,
                // SEAM-03 INV-MD-02: (S4.10b2-1b) only the scope's own actor's idempotency records
                FAMILY_IDEMPOTENCY => self
                    .profile_idem
                    .as_ref()
                    .is_some_and(|p| key.len() > p.len() && key.starts_with(p.as_slice())),
                // SEAM-03 INV-MD-30: the namespace-level partition 0 only: its head, its events
                FAMILY_OUTBOX_PARTITION_HEAD => tail == PROFILE_PARTITION,
                FAMILY_OUTBOX_EVENT => tail.len() > 2 && tail.starts_with(&PROFILE_PARTITION),
                _ => false,
            };
            return if ok { Ok(()) } else { Err(violation()) };
        }
        if !owner_checked(self.purpose) {
            return Ok(());
        }
        let tail = key
            .get(self.header.len().saturating_add(1)..)
            .unwrap_or_default();
        let backup = self.purpose == ScopePurpose::BackupPolicyAdmin;
        let ok = match family {
            FAMILY_NAMESPACE_SECURITY_PROFILE => {
                self.purpose == ScopePurpose::NamespaceProfileAdmin
            }
            // SEAM-03 INV-MD-02: (S4.10b2-2) the profile update's one 0xC3 read: an exact key, a 16-byte security
            // domain under the scope's own namespace header (pinned by `own_key`), never a prefix
            FAMILY_SECURITY_DOMAIN_REGISTRATION => {
                self.purpose == ScopePurpose::NamespaceProfileAdmin && tail.len() == 16
            }
            // SEAM-03 INV-MD-02: (S4.18 B4) BackupRecord kind 0x01 (BackupPolicy) only: never coverage 0x0C or a
            // key-dependency 0x0B row, which the kernel's acceptance alone writes (SEAM-24 INV-BAK-28)
            FAMILY_BACKUP_RECORD => backup && tail.first() == Some(&BACKUP_KIND_POLICY),
            FAMILY_DESTINATION => backup,
            FAMILY_LIMITS_CONFIG => self.purpose == ScopePurpose::LimitsAdmin,
            // SEAM-03 INV-MD-02: (S4.2-B) a tenant target's role check (System 0x06, pinned exactly by `own_key`) and
            // its T2 append (0x20-0x22 under its own tenant's header, pinned exactly by `own_key`); never a namespace
            // target's
            FAMILY_ROLE_BINDING => self.purpose == ScopePurpose::LimitsAdmin && self.limits_tenant,
            // SEAM-03 INV-MD-02: (S4.19 T3 user grant) the T2 append of a tenant user target too (its tenant's header)
            FAMILY_ADMIN_AUDIT_EVENT | FAMILY_ADMIN_AUDIT_HEAD | FAMILY_ADMIN_AUDIT_BATCH => {
                self.purpose == ScopePurpose::LimitsAdmin
                    && (self.limits_tenant || self.limits_user)
            }
            // SEAM-03 INV-MD-16: (S4.7 slice 5) the namespace's own NsPolicy stripes only, never a bucket's
            FAMILY_POLICY_STRIPE => {
                (self.purpose == ScopePurpose::RoleBindingAdmin
                    && tail.first() == Some(&STRIPE_SCOPE_NAMESPACE))
                    // SEAM-03 INV-MD-16: (S4.19 T3) its own bucket's S stripes, or its target's principal mirror, never
                    // the namespace's stripes or another bucket's
                    || self.ownership.as_ref().is_some_and(|o| {
                        key == o.mirror.as_slice()
                            || (key.len() == o.stripe_prefix.len().saturating_add(2)
                                && key.starts_with(&o.stripe_prefix))
                    })
                    // SEAM-03 INV-MD-16: (q143 PR 3) a bucket's stripes only, never the namespace's
                    || (self.purpose == ScopePurpose::BucketIntegrityAdmin
                        && tail.first() == Some(&STRIPE_SCOPE_BUCKET))
            }
            // SEAM-03 INV-MD-02: (S4.7) any of this namespace's role bindings, for the update's grant check; `admit`
            // refuses every write of them; a limits scope never reads them
            // (5b review HIGH) and a job request's action check, read only as well
            FAMILY_NAMESPACE_ROLE_BINDING => {
                namespace_admin(self.purpose) || self.purpose == ScopePurpose::JobRequestAdmin
            }
            // SEAM-03 INV-MD-02: (KMS 2e (ii-a2)) only the scope's own actor's idempotency records; (S3.9 slice 5b B2)
            // a mint's one dedupe marker, already pinned exactly by `own_key`
            FAMILY_IDEMPOTENCY => {
                self.purpose == ScopePurpose::JobRequestedMint
                    || self
                        .profile_idem
                        .as_ref()
                        .is_some_and(|p| key.len() > p.len() && key.starts_with(p.as_slice()))
            }
            // SEAM-03 INV-MD-02: (S3.9 slice 5b B2) the mint's job and grant rows, already pinned exactly by `own_key`;
            // `family_admitted` keeps them read-only
            FAMILY_JOB => self.purpose == ScopePurpose::JobRequestedMint,
            // (5b review HIGH) a job request, now owner-checked, keeps its 403 reads: its namespace's binding head and
            // rows and grant rows (already pinned to the scope's header; `family_admitted` keeps them read-only)
            FAMILY_DESTINATION_GRANT => matches!(
                self.purpose,
                ScopePurpose::JobRequestedMint | ScopePurpose::JobRequestAdmin
            ),
            FAMILY_PLUGIN_BINDING => self.purpose == ScopePurpose::JobRequestAdmin,
            // SEAM-03 INV-MD-30: (KMS 2e (ii-a2)) the namespace-level partition 0 only: its head, its events
            FAMILY_OUTBOX_PARTITION_HEAD => tail == PROFILE_PARTITION,
            FAMILY_OUTBOX_EVENT => tail.len() > 2 && tail.starts_with(&PROFILE_PARTITION),
            // (KMS 2e (ii-a2)) the owner check's two administrative rows, already pinned exactly by `own_key`; (S3.9
            // slice 5b B2) and a mint's Session 0x28
            FAMILY_TENANT_RECORD | FAMILY_PRINCIPAL | FAMILY_SESSION => {
                self.profile_admin_key(family, key) == Some(true)
            }
            // SEAM-03 INV-MD-02: (S4.19 slice (c)) the usage read's own namespace's bucket records and counters, already
            // pinned to the scope's namespace header by `own_key`; `family_admitted` keeps them read-only
            // (merge of #2975 and #3237) guarded, so a BucketOwnershipAdmin transfer reaches its own arm below
            // SEAM-03 INV-MD-02: (q143 PR 3) the namespace's own bucket records too, under the same `own_key` pin
            FAMILY_BUCKET_RECORD
                if matches!(
                    self.purpose,
                    ScopePurpose::LimitsAdmin | ScopePurpose::BucketIntegrityAdmin
                ) =>
            {
                true
            }
            // SEAM-03 INV-MD-02: (S4.19 T3) a counter of one of its buckets (0x04; `put` keeps those read-only) or of
            // its OWN namespace (0x03 and the scope's namespace ID); another namespace's 0x03 shard is refused
            // (merge of #3040 and the fold) guarded, so a BucketOwnershipAdmin transfer reaches its own arm below
            FAMILY_USAGE_COUNTER_SHARD if self.purpose == ScopePurpose::LimitsAdmin => {
                tail.first() == Some(&QUOTA_SCOPE_BUCKET)
                    || self.own_namespace_shard(tail)
                    || self.own_user_shard(tail)
            }
            // SEAM-03 INV-MD-02: (S4.19 T3) the accepted grant's instance, a namespace target's own namespace only
            // (`own_key` pinned the header); (user grant) a point key names the install's own kind: 0x01 for the
            // namespace's grant, 0x02 for a user install (a range read has no tail and is pinned by `scan_of`)
            FAMILY_GRANT_INSTANCE => {
                self.purpose == ScopePurpose::LimitsAdmin
                    && self.limits_ns
                    && tail.first()
                        == Some(if self.limits_user_id.is_some() {
                            &INSTANCE_KIND_PRINCIPAL_NAMESPACE
                        } else {
                            &INSTANCE_KIND_NAMESPACE
                        })
            }
            // SEAM-03 INV-MD-02: (S4.19 T3) a transfer's one bucket record, by its exact key
            FAMILY_BUCKET_RECORD => self
                .ownership
                .as_ref()
                .is_some_and(|o| key == o.record.as_slice()),
            // SEAM-03 INV-MD-02: (S4.19 PR-B) a transfer's point gets of counter shards name its own bucket's only:
            // that bucket's shard prefix and one (dimension, shard) pair
            FAMILY_USAGE_COUNTER_SHARD => self.ownership.as_ref().is_some_and(|o| {
                key.len() == o.shard_prefix.len().saturating_add(4)
                    && key.starts_with(&o.shard_prefix)
            }),
            // SEAM-03 INV-MD-02: (S4.19 T3) the name entry is keyed by name, so it is pinned at the put: only the entry
            // this transaction read, naming the scope's bucket, moves ([`Self::moves_owner`])
            FAMILY_BUCKET_NAME_CATALOG => self.ownership.is_some(),
            _ => false,
        };
        if ok { Ok(()) } else { Err(violation()) }
    }

    /// Under `BackupTicket` (S4.18 T2-1b): `key` (of `family`, already checked to be this scope's) is one the scope may
    /// name, for a write when `write`: a `0xB0` row of kind `0x03`, `0x04`, `0x0B` or `0x0C` (and `0x01` read only); a
    /// `0x0E` row read only; an Idempotency `0x0B` row of its own actor; outbox partition 0's head, or an event in it.
    /// Under `RestoreAdmin` (S4.18 T4-1b) the same, with the `0xB0` kinds `0x06` and `0x0D` written and `0x01`, `0x03`
    /// and `0x04` read only.
    fn ticket_key(&self, family: u8, key: &[u8], write: bool) -> Result<(), MdError> {
        let tail = key
            .get(self.header.len().saturating_add(1)..)
            .unwrap_or_default();
        let restore = self.purpose == ScopePurpose::RestoreAdmin;
        // SEAM-03 INV-MD-02: (S4.18 T4-3e, V7) a restore scope's quota rows are its own namespace's namespace scope
        // only: a 0x60 key `0x03 ‖ own namespace ‖ reservation_id` and the one 0x61 key `0x03 ‖ own namespace ‖ 0x0004 ‖
        // shard 0`; a bucket-scope row or another namespace's is refused
        if matches!(
            family,
            FAMILY_QUOTA_RESERVATION | FAMILY_USAGE_COUNTER_SHARD
        ) && (restore || self.purpose == ScopePurpose::RestoreStage)
        {
            let own = self
                .header
                .get(self.header.len().saturating_sub(16)..)
                .filter(|n| n.len() == 16);
            let scoped = own.is_some()
                && tail.first() == Some(&QUOTA_SCOPE_NAMESPACE)
                && tail.get(1..17) == own;
            let ok = scoped
                && match family {
                    FAMILY_QUOTA_RESERVATION => tail.len() == 33,
                    _ => tail.get(17..) == Some(&RESTORE_QUOTA_SHARD[..]),
                };
            return if ok { Ok(()) } else { Err(violation()) };
        }
        // SEAM-03 INV-MD-02: (S4.18 T4-3a) a staging scope names exactly its restore's record and its namespace's head
        // (compare-and-set, by `put`'s ticket rule), and outbox partition 0; nothing else, its idempotency rows included
        if self.purpose == ScopePurpose::RestoreStage {
            let ok = match (family, self.stage.as_deref()) {
                (FAMILY_BACKUP_RECORD, Some(p)) => key == p.record || key == p.head,
                (FAMILY_OUTBOX_PARTITION_HEAD, Some(_)) => tail == PROFILE_PARTITION,
                (FAMILY_OUTBOX_EVENT, Some(_)) => {
                    tail.len() > 2 && tail.starts_with(&PROFILE_PARTITION)
                }
                _ => false,
            };
            return if ok { Ok(()) } else { Err(violation()) };
        }
        let ok = match family {
            // SEAM-03 INV-MD-02: (S4.18 T4-1b) the restore's own kinds; the policy, the state (latest accepted) and
            // the checkpoint (the same-cluster cross-check) read only
            FAMILY_BACKUP_RECORD if restore => match tail.first().copied() {
                Some(BACKUP_KIND_RESTORE | BACKUP_KIND_RESTORE_HEAD) => true,
                Some(BACKUP_KIND_POLICY | BACKUP_KIND_STATE | BACKUP_KIND_CHECKPOINT) => !write,
                _ => false,
            },
            // SEAM-03 INV-MD-02: (S4.18 T2-1b) the ticket's own kinds, with the key-dependency 0x0B kind the acceptance
            // alone writes (SEAM-24 INV-BAK-28; owner ruling of 17 November 2026) under the coverage 0x0C rules; the
            // policy and destination read only
            // SEAM-24 INV-BAK-20: (S4.18 T5-1) and the ExportRecord 0x07 the export open and close write, under the same
            // point-get-then-compare-and-set rules (the SEAM-03 owner's ruling Q2, 21 November 2026)
            FAMILY_BACKUP_RECORD => match tail.first().copied() {
                Some(
                    BACKUP_KIND_STATE
                    | BACKUP_KIND_CHECKPOINT
                    | BACKUP_KIND_KEY_DEPENDENCY
                    | BACKUP_KIND_COVERAGE
                    | BACKUP_KIND_EXPORT,
                ) => true,
                Some(BACKUP_KIND_POLICY) => !write,
                _ => false,
            },
            FAMILY_DESTINATION => !write,
            FAMILY_IDEMPOTENCY => self
                .profile_idem
                .as_ref()
                .is_some_and(|p| key.len() > p.len() && key.starts_with(p.as_slice())),
            // SEAM-03 INV-MD-30: the namespace-level partition 0 only: its head, its events
            FAMILY_OUTBOX_PARTITION_HEAD => tail == PROFILE_PARTITION,
            FAMILY_OUTBOX_EVENT => tail.len() > 2 && tail.starts_with(&PROFILE_PARTITION),
            _ => false,
        };
        if ok { Ok(()) } else { Err(violation()) }
    }

    /// Under `ImportAdmit` (S4.18 T5-2): `key` (of `family`, already checked to be this scope's) is one the scope may
    /// name, for a write when `write`: a `0xB0` row of kind `0x08` (ImportRecord) only; the namespace's own fence row (its
    /// one key), a `0x0E` Destination, `0x02` bucket-name or `0x03` bucket row read only; an Idempotency `0x0B` row of its
    /// own actor; outbox partition 0's head, or an event in it.
    fn import_key(&self, family: u8, key: &[u8], write: bool) -> Result<(), MdError> {
        let tail = key
            .get(self.header.len().saturating_add(1)..)
            .unwrap_or_default();
        let ok = match family {
            // SEAM-03 INV-MD-02: SEAM-24 INV-BAK-19: an import writes its own record only, never another 0xB0 kind
            FAMILY_BACKUP_RECORD => tail.first() == Some(&BACKUP_KIND_IMPORT),
            // The destination namespace's fence (SEAM-06), its one row (empty tail), read for I1 in the admit's txn
            FAMILY_NAMESPACE_FENCE => !write && tail.is_empty(),
            FAMILY_DESTINATION | FAMILY_BUCKET_RECORD => !write,
            crate::authority::FAMILY_BUCKET_NAME_CATALOG => !write,
            FAMILY_IDEMPOTENCY => self
                .profile_idem
                .as_ref()
                .is_some_and(|p| key.len() > p.len() && key.starts_with(p.as_slice())),
            // SEAM-03 INV-MD-30: the namespace-level partition 0 only: its head, its events
            FAMILY_OUTBOX_PARTITION_HEAD => tail == PROFILE_PARTITION,
            FAMILY_OUTBOX_EVENT => tail.len() > 2 && tail.starts_with(&PROFILE_PARTITION),
            _ => false,
        };
        if ok { Ok(()) } else { Err(violation()) }
    }

    /// (S4.19 T3) Whether a `0x61` key tail (after the family byte) names a shard of this namespace target's OWN
    /// namespace: `scope_kind` `0x03` then the scope's namespace ID (the last 16 bytes of its namespace header).
    fn own_namespace_shard(&self, tail: &[u8]) -> bool {
        let own = self
            .header
            .get(self.header.len().saturating_sub(16)..)
            .filter(|n| n.len() == 16);
        self.limits_ns
            && self.limits_user_id.is_none()
            && own.is_some()
            && tail.first() == Some(&QUOTA_SCOPE_NAMESPACE)
            && tail.get(1..17) == own
    }

    /// (S4.19 T3 user grant) Whether a `0x61` key tail names a shard of this user install's OWN target user in its
    /// namespace: `scope_kind` `0x06` then the scope's target user ID (the namespace is the header's).
    fn own_user_shard(&self, tail: &[u8]) -> bool {
        self.limits_ns
            && self.limits_user_id.is_some_and(|u| {
                tail.first() == Some(&QUOTA_SCOPE_PRINCIPAL_IN_NAMESPACE)
                    && tail.get(1..17) == Some(u.as_slice())
            })
    }

    /// (S4.19 T3 follow-up) Under `LimitsAdmin`: whether the OutboxEvent `v` (its key already pinned to partition 0 of
    /// the scope's own header) may be appended: `audit.required` (the document write's T1 row), or one `limits.changed`
    /// on a namespace target, after this transaction wrote its GrantInstance, whose data decodes and names the scope's
    /// own namespace. Anything else (another class, an undecodable body or data, another namespace, a second event, no
    /// install in this transaction) is refused.
    fn limits_event_ok<R: Record>(&mut self, v: &R) -> bool {
        if R::DOMAIN != DomainClass::Namespace || R::FAMILY != FAMILY_OUTBOX_EVENT {
            return false;
        }
        let mut body = Vec::new();
        if v.encode_body(&mut body).is_err() {
            return false;
        }
        let Ok(e) = <OutboxEvent as ::prost::Message>::decode(body.as_slice()) else {
            return false;
        };
        match class_of(&e.r#type) {
            Some(EventClass::AuditRequired) => true,
            Some(EventClass::LimitsChanged) => {
                let own = self
                    .header
                    .get(self.header.len().saturating_sub(16)..)
                    .filter(|n| n.len() == 16);
                // SEAM-03 INV-MD-02: (nv-stx5's condition 2) its own namespace only, never another's scope ID;
                // (S4.19 T3 user grant) the scope's kind too: a namespace target emits {0x03, its namespace}, a user
                // install {0x06, its target user} and never the other's
                let (kind, id) = match &self.limits_user_id {
                    Some(u) => (
                        u32::from(QUOTA_SCOPE_PRINCIPAL_IN_NAMESPACE),
                        Some(u.as_slice()),
                    ),
                    None => (u32::from(QUOTA_SCOPE_NAMESPACE), own),
                };
                let ok = self.limits_ns
                    && self.limits_installed
                    && !self.limits_emitted
                    && own.is_some()
                    && LimitsChanged::decode_data(&e.data).is_ok_and(|d| {
                        d.scope_kind == kind && id.is_some() && Some(d.scope_id.as_slice()) == id
                    });
                self.limits_emitted |= ok;
                ok
            }
            _ => false,
        }
    }

    /// Under `BindingAdmin` (S2.7 task 3, nv-stx5's conditions 1-4): `key` (of `family`, already checked to be this
    /// namespace's) is one the binding scope may name: a `0x80` row under its bucket's prefix (the head row included);
    /// exactly its bucket's `0x03` row; a `0x0B` row of its own actor; outbox partition 0's head, or an event in it;
    /// (S3.5 (b)) one `0x44` grant row of its namespace. A scope with no bucket names no `0x80` or `0x03` row.
    fn binding_key(&self, family: u8, key: &[u8]) -> Result<(), MdError> {
        let tail = key
            .get(self.header.len().saturating_add(1)..)
            .unwrap_or_default();
        let ok = match family {
            // SEAM-03 INV-MD-02: (condition 1) the grant bucket's binding rows and head row only
            FAMILY_PLUGIN_BINDING => self
                .binding
                .as_ref()
                .is_some_and(|(p, _)| key.len() > p.len() && key.starts_with(p.as_slice())),
            // SEAM-03 INV-MD-02: (condition 3) a point get of exactly the grant bucket's record
            FAMILY_BUCKET_RECORD => self
                .binding
                .as_ref()
                .is_some_and(|(_, b)| b.as_slice() == key),
            // SEAM-03 INV-MD-02: (condition 2) only the scope's own actor's idempotency records
            FAMILY_IDEMPOTENCY => self
                .profile_idem
                .as_ref()
                .is_some_and(|p| key.len() > p.len() && key.starts_with(p.as_slice())),
            // SEAM-03 INV-MD-30: (condition 4) the namespace-level partition 0 only: its head, its events
            FAMILY_OUTBOX_PARTITION_HEAD => tail == PROFILE_PARTITION,
            FAMILY_OUTBOX_EVENT => tail.len() > 2 && tail.starts_with(&PROFILE_PARTITION),
            // already pinned to one of the scope tenant's installation keys by `own_key`
            FAMILY_TENANT_INSTALLATION => true,
            // SEAM-03 INV-MD-02: (S3.5 (b)) exactly one grant key of this namespace: the family byte and one 16-byte
            // grant_id (another namespace's grant has another header and never gets here)
            FAMILY_DESTINATION_GRANT => tail.len() == 16,
            // SEAM-03 INV-MD-02: (CT-AUZ-34 1a) exactly the scope's own actor's principal mirror, pinned at `new`: the
            // claim's live-grantee read, never another principal's row or another stripe
            FAMILY_POLICY_STRIPE => self
                .profile_admin
                .iter()
                .any(|(f, k)| *f == FAMILY_POLICY_STRIPE && k.as_slice() == key),
            _ => false,
        };
        if ok { Ok(()) } else { Err(violation()) }
    }

    /// Under `BindingAdmin` (nv-stx5's condition 5): the scope's deadline has not passed. Every other purpose: nothing.
    fn live(&self) -> Result<(), MdError> {
        match self.deadline {
            // SEAM-03 INV-MD-02: (condition 5) a spent BindingAdmin grant reaches nothing, at every gate call
            Some(d) if d.expired(std::time::Instant::now()) => Err(violation()),
            _ => Ok(()),
        }
    }

    /// Under `LbAdapter` (S4.20 slice 1): `key` (of `family`, already checked to be this scope's) is one the meter
    /// append may name: a `0x0B` row of its own producer, outbox partition 0's head or an event in it. NsPolicy stripe 0
    /// is pinned exactly by [`Self::own_key`].
    /// (S3.9 slice 5) Under `JobRequestAdmin` the same rule, less the stripes: its own actor's `0x0B` rows and outbox
    /// partition 0.
    fn meter_key(&self, family: u8, key: &[u8]) -> Result<(), MdError> {
        let job = self.purpose == ScopePurpose::JobRequestAdmin;
        if self.purpose != ScopePurpose::LbAdapter && !job {
            return Ok(());
        }
        let tail = key
            .get(self.header.len().saturating_add(1)..)
            .unwrap_or_default();
        let ok = match family {
            // SEAM-03 INV-MD-02: (S3.9 slice 5) a job request never reaches a stripe; it reads its namespace's own
            // binding rows and grant rows (already pinned to the scope's header; `family_admitted` keeps them read-only)
            FAMILY_POLICY_STRIPE if job => false,
            FAMILY_PLUGIN_BINDING | FAMILY_DESTINATION_GRANT => job,
            // SEAM-03 INV-MD-02: (5b review HIGH, nv-stx5's ruling of 19 November 2026) the action check's reads: its
            // namespace's role bindings (read only) and the owner check's two exact administrative rows
            FAMILY_NAMESPACE_ROLE_BINDING => job,
            FAMILY_TENANT_RECORD | FAMILY_PRINCIPAL => {
                job && self.profile_admin_key(family, key) == Some(true)
            }
            // SEAM-03 INV-MD-61: only the scope's own producer's idempotency records, never another producer's
            FAMILY_IDEMPOTENCY => self
                .profile_idem
                .as_ref()
                .is_some_and(|p| key.len() > p.len() && key.starts_with(p.as_slice())),
            // SEAM-03 INV-MD-30: partition 0 only: its head, its events
            FAMILY_OUTBOX_PARTITION_HEAD => tail == PROFILE_PARTITION,
            FAMILY_OUTBOX_EVENT => tail.len() > 2 && tail.starts_with(&PROFILE_PARTITION),
            FAMILY_POLICY_STRIPE => true,
            _ => false,
        };
        if ok { Ok(()) } else { Err(violation()) }
    }

    /// Under a grant purpose: `key` is a key of this scope's own namespace and names a record of family `family` (the
    /// logical family under an ObjectGroup `0xE7` key, so an object's `0x11` version qualifies) (INV-MD-02). A forged
    /// key of another namespace or family is refused before the store sees it.
    fn own_key(&self, family: u8, key: &[u8]) -> Result<(), MdError> {
        if !self.restricted() {
            return Ok(());
        }
        if self.purpose == ScopePurpose::CredentialReset {
            return match self.reset_target.as_deref() {
                Some((t, p)) if exact_reset_key(t, p, family, key) => Ok(()),
                _ => Err(violation()),
            };
        }
        // SEAM-03 INV-MD-02: (S85, nv-stx5's ruling) a BindingState scope names only its own binding's 0x85 rows and its
        // own binding's 0x80 rows in its bucket; another binding's, bucket's or namespace's key is refused
        if self.purpose == ScopePurpose::BindingState {
            let own = self
                .binding
                .as_ref()
                .is_some_and(|p| state_owns(p, family, key));
            return if own { Ok(()) } else { Err(violation()) };
        }
        // SEAM-03 INV-MD-02: (S4.19 T3) a BudgetGrantAdmin scope names exactly the keys its pins list
        if self.purpose == ScopePurpose::BudgetGrantAdmin {
            return match &self.budget {
                Some(b) => b.own_key(family, key),
                None => Err(violation()),
            };
        }
        // SEAM-03 INV-MD-02: (S4.19 T1 slice 5, purpose 44) a point read names exactly one tenant's TenantRecord 0x01
        // key, `01 20 01 ‖ tenant ‖ 01` with nothing after it; anything else (a 0x02 or 0x04 key, a prefix, a widened
        // or a system-scope 0x01 key) is refused
        if self.purpose == ScopePurpose::SystemInventoryRead {
            let ok = family == FAMILY_TENANT_RECORD && exact_tenant_record_key(key);
            return if ok { Ok(()) } else { Err(violation()) };
        }
        if self.purpose == ScopePurpose::TenantInventoryRead {
            let ok = match family {
                // SEAM-03 INV-MD-02: (S4.19 T1 slice 3, nv-stx5's yes, 18 Nov, purpose 42, C3) exactly the scope
                // tenant's TenantRecord key, pinned at `new`
                FAMILY_TENANT_RECORD => self
                    .profile_admin
                    .iter()
                    .any(|(f, k)| *f == family && k.as_slice() == key),
                // SEAM-03 INV-MD-02: (S4.19 T1 slice 3, nv-stx5's yes, 18 Nov, purpose 42, C3) one 0x04 row by its
                // exact key under the scope tenant's home: the owner check's actor row (pinned at `new`) or the user
                // get's row; never a system-home or another tenant's principal, a prefix or a widened key
                FAMILY_PRINCIPAL => {
                    self.profile_admin
                        .iter()
                        .any(|(f, k)| *f == family && k.as_slice() == key)
                        || self.inventory_row(key)
                }
                _ => false,
            };
            return if ok { Ok(()) } else { Err(violation()) };
        }
        // SEAM-03 INV-MD-02: (S4.2-C) the System grant names exactly one System 0x06 row per key, its actor's or its
        // subject's system-home 0x04, the first-grant marker, one of its own actor's 0x0B rows, and one 0x20/0x21/0x22
        // row under the System header; anything else (another principal, a tenant's row, a prefix) is refused
        if self.purpose == ScopePurpose::SystemRoleBindingAdmin {
            let exact = self.system_grant
                && match family {
                    FAMILY_ROLE_BINDING => exact_system_binding_key(key),
                    FAMILY_PRINCIPAL | FAMILY_SYSTEM_FIRST_GRANT => self
                        .authz_exact
                        .iter()
                        .any(|(f, k)| *f == family && k.as_slice() == key),
                    FAMILY_ADMIN_IDEMPOTENCY => self
                        .profile_idem
                        .as_ref()
                        .is_some_and(|p| key.len() > p.len() && key.starts_with(p.as_slice())),
                    FAMILY_ADMIN_AUDIT_EVENT
                    | FAMILY_ADMIN_AUDIT_HEAD
                    | FAMILY_ADMIN_AUDIT_BATCH => exact_admin_audit_key(&self.header, family, key),
                    _ => false,
                };
            return if exact { Ok(()) } else { Err(violation()) };
        }
        // SEAM-03 INV-MD-02: (S3.6 slice 1a) the tenant create names exactly one System 0x06 row per key, its actor's
        // system-home 0x04 and its new root's 0x04, its new tenant's 0x01, one system TenantNameIndex 0x02 row, one of
        // its own actor's 0x0B rows, and one 0x20/0x21/0x22 row under the System header; anything else (another
        // principal or tenant, a prefix) is refused
        if self.purpose == ScopePurpose::TenantCreate {
            let exact = self.tenant_create
                && match family {
                    FAMILY_ROLE_BINDING => exact_system_binding_key(key),
                    FAMILY_PRINCIPAL | FAMILY_TENANT_RECORD => self
                        .authz_exact
                        .iter()
                        .any(|(f, k)| *f == family && k.as_slice() == key),
                    FAMILY_TENANT_NAME_INDEX => system_name_index_key(key),
                    FAMILY_ADMIN_IDEMPOTENCY => self
                        .profile_idem
                        .as_ref()
                        .is_some_and(|p| key.len() > p.len() && key.starts_with(p.as_slice())),
                    FAMILY_ADMIN_AUDIT_EVENT
                    | FAMILY_ADMIN_AUDIT_HEAD
                    | FAMILY_ADMIN_AUDIT_BATCH => exact_admin_audit_key(&self.header, family, key),
                    _ => false,
                };
            return if exact { Ok(()) } else { Err(violation()) };
        }
        // SEAM-03 INV-MD-02: (S3.6 slice 1b) the namespace create names exactly one System 0x06 row per key, one of its
        // tenant's NamespaceNameIndex 0x2E rows, one of its own actor's 0x0B rows, one 0x20/0x21/0x22 row under the System
        // header, and otherwise one of its exact keys (the actor's 0x04, the tenant's 0x01, its NamespaceOwnership 0x02,
        // its new namespace's 0x0F, 0xC0 version 1 and 0x05 stripes); anything else (another principal, tenant or
        // namespace, a bucket stripe, another profile version, a prefix) is refused. The family alone is ambiguous across
        // domains, so the exact keys carry their domain in their bytes
        if self.purpose == ScopePurpose::NamespaceCreate {
            let exact = self.namespace_create
                && match family {
                    FAMILY_ROLE_BINDING => exact_system_binding_key(key),
                    FAMILY_NAMESPACE_NAME_INDEX => self
                        .authz_exact
                        .iter()
                        .any(|(f, t)| *f == family && tenant_name_row_key(key, t)),
                    FAMILY_ADMIN_IDEMPOTENCY => self
                        .profile_idem
                        .as_ref()
                        .is_some_and(|p| key.len() > p.len() && key.starts_with(p.as_slice())),
                    FAMILY_ADMIN_AUDIT_EVENT
                    | FAMILY_ADMIN_AUDIT_HEAD
                    | FAMILY_ADMIN_AUDIT_BATCH => exact_admin_audit_key(&self.header, family, key),
                    // (S2.x-M) and one principal mirror row of its new namespace (stripe 0): the tenant root's, which
                    // CP-019 names from the TenantRecord this transaction reads (the grant does not carry the root)
                    FAMILY_POLICY_STRIPE => self.authz_exact.iter().any(|(f, k)| {
                        (*f == family && k.as_slice() == key)
                            || (*f == FAMILY_NAMESPACE_FENCE && new_namespace_mirror_key(key, k))
                    }),
                    _ => self
                        .authz_exact
                        .iter()
                        .any(|(f, k)| *f == family && k.as_slice() == key),
                };
            return if exact { Ok(()) } else { Err(violation()) };
        }
        // SEAM-03 INV-MD-02: (KMS 2e (ii-a2)) the owner check's administrative reads are pinned to their exact keys
        if let Some(exact) = self.profile_admin_key(family, key) {
            return if exact { Ok(()) } else { Err(violation()) };
        }
        // SEAM-03 INV-MD-02: (S3.9 slice 5b B2, nv-stx5's ruling (1)) the mint's job, grant and marker rows are exact
        // keys pinned at construction (its session is the owner check's, above); its outbox rows go to the namespace
        // header check below (the event read is pinned exactly in `get`, the audit insert to partition 0 in
        // `profile_key`)
        if self.purpose == ScopePurpose::JobRequestedMint
            && matches!(
                family,
                FAMILY_JOB | FAMILY_DESTINATION_GRANT | FAMILY_IDEMPOTENCY
            )
        {
            let exact = self
                .mint_exact
                .iter()
                .any(|(f, k)| *f == family && k.as_slice() == key);
            return if exact { Ok(()) } else { Err(violation()) };
        }
        if self.purpose == ScopePurpose::InstallationAdmin && family == FAMILY_ADMIN_IDEMPOTENCY {
            // SEAM-03 INV-MD-02: (S2.7 task 3 slice 1, nv-stx5's ruling) only the scope's own actor's rows, under its own
            // tenant's header
            let own = self
                .profile_idem
                .as_ref()
                .is_some_and(|p| key.len() > p.len() && key.starts_with(p.as_slice()));
            return if own { Ok(()) } else { Err(violation()) };
        }
        if matches!(
            self.purpose,
            ScopePurpose::BindingAdmin | ScopePurpose::InstallationAdmin
        ) && family == FAMILY_TENANT_INSTALLATION
        {
            // SEAM-03 INV-MD-02: (nv-stx5's item 3) exactly one installation row of the scope's own tenant
            let exact = self.installations.as_ref().is_some_and(|p| {
                key.len() == p.len().saturating_add(16) && key.starts_with(p.as_slice())
            });
            return if exact { Ok(()) } else { Err(violation()) };
        }
        // SEAM-03 INV-MD-02: (WP-D3-19 task 2) a limits scope's `0x09` keys sit under its tenant's administrative header,
        // not the namespace's: exactly its target's document or its tenant's (`family_admitted` fixed the domain)
        if self.purpose == ScopePurpose::LimitsAdmin && family == FAMILY_LIMITS_CONFIG {
            let k = Some(key);
            return if self.limits_target.as_deref() == k || self.limits_parent.as_deref() == k {
                Ok(())
            } else {
                Err(violation())
            };
        }
        // SEAM-03 INV-MD-02: (S4.2-B) a tenant target's role check reads exactly one System 0x06 row per key, and its
        // T2 append names exactly one 0x20/0x21/0x22 row under its own tenant's header; a namespace target names none
        if self.purpose == ScopePurpose::LimitsAdmin {
            let pinned = match family {
                FAMILY_ROLE_BINDING => Some(self.limits_tenant && exact_system_binding_key(key)),
                FAMILY_ADMIN_AUDIT_EVENT | FAMILY_ADMIN_AUDIT_HEAD | FAMILY_ADMIN_AUDIT_BATCH => {
                    Some(
                        (self.limits_tenant || self.limits_user)
                            && exact_admin_audit_key(&self.header, family, key),
                    )
                }
                _ => None,
            };
            match pinned {
                Some(true) => return Ok(()),
                Some(false) => return Err(violation()),
                None => {}
            }
        }
        if matches!(
            self.purpose,
            ScopePurpose::ClusterAccountLookup | ScopePurpose::ClusterSessionIssue
        ) {
            return if exact_account_key(family, key) {
                Ok(())
            } else {
                Err(violation())
            };
        }
        // SEAM-03 INV-MD-02: (S4.21 cluster logout) the revoke's 0x29 and 0x28 keys are exact, as the verifier's, and
        // only under the system administrative scope its product constructor builds
        if matches!(
            self.purpose,
            ScopePurpose::ClusterSessionRead | ScopePurpose::ClusterSessionRevoke
        ) {
            let scoped = self.purpose != ScopePurpose::ClusterSessionRevoke || self.system_admin;
            return if scoped && exact_session_key(family, key) {
                Ok(())
            } else {
                Err(violation())
            };
        }
        if is_admin_audit(self.purpose) {
            // SEAM-03 INV-MD-02: (S1.18 (C), nv-stx5's conditions) exactly one row of the family under the scope's own
            // Administrative header; another tenant's or the system's row, a prefix or a widened key never reaches
            // the store
            return if exact_admin_audit_key(&self.header, family, key) {
                Ok(())
            } else {
                Err(violation())
            };
        }
        if self.purpose == ScopePurpose::NamespaceAuditSeal {
            // SEAM-03 INV-MD-02: (B5-18 M1, nv-stx5's conditions) one exact key under the scope's own namespace header:
            // an audit-sealer cursor row, or one T1 batch; another namespace's row, another consumer's cursor, another
            // stream's batch, a prefix or a widened key never reaches the store
            let exact = match family {
                FAMILY_OUTBOX_CONSUMER => self.own_cursor(key),
                FAMILY_AUDIT_BATCH => exact_t1_batch_key(&self.header, key),
                _ => false,
            };
            return if exact { Ok(()) } else { Err(violation()) };
        }
        // SEAM-03 INV-MD-02: (S4.21, nv-stx5's items 3 and 5) the stripe and the subject's 0x04 are exact keys; any
        // other stripe, principal or home is refused
        // (S3.6 slice 1b) and its own NamespaceOwnership 0x02, one exact key (family_admitted reads 0x02 in the
        // infrastructure domain only)
        if (self.purpose == ScopePurpose::NamespaceAuthzRead
            && matches!(
                family,
                FAMILY_POLICY_STRIPE | FAMILY_PRINCIPAL | FAMILY_NAMESPACE_OWNERSHIP
            ))
            || (self.purpose == ScopePurpose::LbAdapter && family == FAMILY_POLICY_STRIPE)
        {
            let exact = self
                .authz_exact
                .iter()
                .any(|(f, k)| *f == family && k.as_slice() == key);
            return if exact { Ok(()) } else { Err(violation()) };
        }
        // SEAM-03 INV-MD-02: (S5.8 slice 1, item 4 (b), (c)) a System 0x06 row by its exact key, or the subject's
        // system-home 0x04 (that one key); a tenant's 0x06, another principal or home is refused
        if self.purpose == ScopePurpose::RoleBindingRead {
            let exact = match family {
                FAMILY_ROLE_BINDING => exact_system_binding_key(key),
                _ => self
                    .authz_exact
                    .iter()
                    .any(|(f, k)| *f == family && k.as_slice() == key),
            };
            return if exact { Ok(()) } else { Err(violation()) };
        }
        // SEAM-03 INV-MD-02: (S5.8 slice 2) one group's exact 0x0B key, and the two administrative rows by their exact
        // keys only (another principal's 0x04, another binding's or a tenant's 0x06 is refused)
        if self.purpose == ScopePurpose::IngressGroupsWrite {
            let exact = match family {
                FAMILY_INGRESS_GROUP => exact_ingress_group_key(key),
                _ => self
                    .authz_exact
                    .iter()
                    .any(|(f, k)| *f == family && k.as_slice() == key),
            };
            return if exact { Ok(()) } else { Err(violation()) };
        }
        // SEAM-03 INV-MD-02: (S5.8 slice 1, item 3 (b)) one group's exact infrastructure 0x0B key
        if self.purpose == ScopePurpose::IngressGroups {
            return if exact_ingress_group_key(key) {
                Ok(())
            } else {
                Err(violation())
            };
        }
        // SEAM-03 INV-MD-02: a grant scope reaches only its own namespace, and only the family it names
        let named = read_header(key).is_ok_and(|(h, _)| h.record_family == family);
        // (P9 9b-3, nv-stx5's ruling) the bootstrap scope: 0x2B and 0x02 under the system header, 0x01 and 0x04 under
        // the latched tenant's header only (none without a latched tenant); a forged header is refused here
        let header = match (self.purpose, family) {
            // SEAM-03 INV-MD-02: (S4.2-D) the system-root step's scope (no latched tenant): the system root's 0x04 and
            // 0x25 at the system home, under the system header only; never a tenant's row
            (ScopePurpose::ClusterBootstrap, FAMILY_PRINCIPAL | FAMILY_LOCAL_CREDENTIAL)
                if self.boot_tenant_header.is_none() =>
            {
                self.header.as_slice()
            }
            // (P9 root login) 0x25 as 0x04: the root's credential lives at its home, the latched tenant
            (
                ScopePurpose::ClusterBootstrap,
                FAMILY_TENANT_RECORD | FAMILY_PRINCIPAL | FAMILY_LOCAL_CREDENTIAL,
            ) => self.boot_tenant_header.as_deref().unwrap_or_default(),
            // SEAM-03 INV-MD-02: (S4.2-D) the system-root step's scope: 0x03 (read only, `put`), 0x05 and 0x2D under the
            // system header
            (
                ScopePurpose::ClusterBootstrap,
                FAMILY_PRODUCT_REALM | FAMILY_PRINCIPAL_BY_LOGIN_NAME | FAMILY_SYSTEM_ROOT,
            ) if self.boot_tenant_header.is_none() => self.header.as_slice(),
            // (P9 9b-3b) 0x02: the system header, under a latched-tenant grant only
            (ScopePurpose::ClusterBootstrap, FAMILY_TENANT_NAME_INDEX)
                if self.boot_tenant_header.is_none() =>
            {
                &[]
            }
            // SEAM-03 INV-MD-02: (S4.2-D) the tenant-rows scope never reaches the system root's record
            (ScopePurpose::ClusterBootstrap, FAMILY_SYSTEM_ROOT) => &[],
            _ => self.header.as_slice(),
        };
        if header.is_empty() || !key.starts_with(header) || !named {
            return Err(violation());
        }
        Ok(())
    }

    /// (S3.6 slice 2; SEAM-03 owner nv-stx's ruling Q3 of 20 November 2026) The one `PrincipalAdmin` arm: under that
    /// purpose (unrestricted otherwise, so the S3 CreatePrincipal context passes exactly as before) the NamespaceFence
    /// `0x0F` family is reached only by a point get (`point` = `Some(key)`) of the scope's own namespace's row, its key
    /// exactly the scope's namespace header and the family byte, nothing after it: the record that holds the
    /// namespace's owning tenant (its owner stamp, and the key's tenant) and its lifecycle (`fence_state`), which the
    /// grant-built `PrincipalAdmin` scope of `POST /v1/tenants/{tenant_id}/users` reads before it creates anything. A
    /// range read, write or delete of `0x0F` (`point` = `None`) is refused. Every other purpose and family is unchanged.
    // SEAM-03 INV-MD-02: (nv-stx's Q3) one read of the grant's own namespace's record, never another namespace's key
    fn principal_admin_fence(
        &self,
        domain: DomainClass,
        family: u8,
        point: Option<&[u8]>,
    ) -> Result<(), MdError> {
        if self.purpose != ScopePurpose::PrincipalAdmin
            || domain != DomainClass::Namespace
            || family != FAMILY_NAMESPACE_FENCE
        {
            return Ok(());
        }
        let exact = point.is_some_and(|k| {
            !self.header.is_empty()
                && k.len() == self.header.len().saturating_add(1)
                && k.starts_with(self.header.as_slice())
                && k.last() == Some(&FAMILY_NAMESPACE_FENCE)
        });
        if exact { Ok(()) } else { Err(violation()) }
    }

    /// (S3.6 slice 2, the M2 re-check; SEAM-03 owner nv-stx's ruling) The second and third `PrincipalAdmin` arms: under
    /// that purpose the administrative Principal `0x04` and RoleBinding `0x06` families are reached only by a point get
    /// (`point` = `Some(key)`) of the exact keys a grant-built tenant-user scope's allow names (`authz_exact`: the
    /// actor's system-home `0x04` and the deciding System `0x06`), the two rows CP-019 re-reads in the write's
    /// transaction. A range read, write or delete (`point` = `None`), another principal's or home's `0x04`, another
    /// binding's `0x06`, and any of them under the S3 CreatePrincipal scope (no allow, so no exact key) are refused.
    /// Every other purpose, domain and family is unchanged.
    // SEAM-03 INV-MD-02: (nv-stx's ruling (2)) two exact point gets from the grant, never a scan, another row or a put
    fn principal_admin_allow(
        &self,
        domain: DomainClass,
        family: u8,
        point: Option<&[u8]>,
    ) -> Result<(), MdError> {
        if self.purpose != ScopePurpose::PrincipalAdmin
            || domain != DomainClass::Administrative
            || !matches!(family, FAMILY_PRINCIPAL | FAMILY_ROLE_BINDING)
        {
            return Ok(());
        }
        let exact = point.is_some_and(|key| {
            self.authz_exact
                .iter()
                .any(|(f, k)| *f == family && k.as_slice() == key)
        });
        if exact { Ok(()) } else { Err(violation()) }
    }

    /// (S3.6 MAJOR, tenancy; SEAM-03 co-owner nv-stx5) Whether writing `v` at `key` with `expected` is the one
    /// Principal `0x04` write a grant-built create-user `PrincipalAdmin` scope may make (`user_principal`): the
    /// administrative `0x04` family, exactly its grant principal's key homed in its own tenant, insert-if-absent
    /// (`expected` `Some(None)`; never a plain put, a replace or a compare-and-set), a body byte for byte
    /// [`crate::records::tenant_create::local_user_principal`] of (scope tenant, grant principal) (kind `LocalUser`,
    /// `Active`, `state_generation` 1), and not yet inserted in this transaction. `false` for every other scope, family,
    /// key, value or expectation, so [`ScopeGate::put`] leaves the write to the allow arm, which refuses it.
    // SEAM-03 INV-MD-02: (S3.6 MAJOR) one exact key from the grant, inserted once; never another principal's or home's row
    fn inserts_user_principal<R: Record>(
        &self,
        domain: DomainClass,
        family: u8,
        key: &[u8],
        v: &R,
        expected: Option<Option<u64>>,
    ) -> bool {
        let Some(arm) = self.user_principal.as_deref() else {
            return false;
        };
        if self.purpose != ScopePurpose::PrincipalAdmin
            || domain != DomainClass::Administrative
            || family != FAMILY_PRINCIPAL
            || arm.inserted
            || expected != Some(None)
            || key != arm.key.as_slice()
        {
            return false;
        }
        use crate::records::cluster_session::PrincipalRecord;
        let want = crate::records::tenant_create::local_user_principal(arm.tenant, arm.principal);
        let (mut got, mut exact) = (Vec::new(), Vec::new());
        R::SCHEMA_ID == <PrincipalRecord as Record>::SCHEMA_ID
            && R::SCHEMA_VERSION == <PrincipalRecord as Record>::SCHEMA_VERSION
            && v.encode_body(&mut got).is_ok()
            && want.encode_body(&mut exact).is_ok()
            && got == exact
    }

    /// (S3.6 slice 2; SEAM-03 owner nv-stx's M1 ruling (iii) of 20 November 2026) The fourth `PrincipalAdmin` arm: under
    /// that purpose every administrative family but the Principal `0x04` and RoleBinding `0x06` the allow arms judge is
    /// refused, except AdminIdempotency `0x0B` keys of the grant-built tenant-user scope's own actor under its own
    /// tenant's administrative header (`profile_idem`: `01 20 01 ‖ tenant ‖ 0B ‖ actor`, then the key's tail), by
    /// point get (`op` = `Get`) or insert-if-absent put (`op` = `Put`, `insert`). A range read, an overwrite, a delete,
    /// another actor's or tenant's `0x0B`, the System header's, and any other administrative family (a TenantRecord
    /// `0x01`, a LimitsConfig `0x09`, ...) are refused, as is every `0x0B` key under the S3 CreatePrincipal scope (no
    /// allow, no prefix). (S2.x-M2) One exception: an add-credential scope also point-gets its own tenant's
    /// TenantRecord `0x01` (exactly that key). The namespace domain is unchanged.
    // SEAM-03 INV-MD-02: (nv-stx's M1 ruling (iii)) the grant's own tenant's 0x0B of its own actor, Get and Put only
    fn principal_admin_idem(
        &self,
        domain: DomainClass,
        family: u8,
        op: FamilyOp,
        key: Option<&[u8]>,
        insert: bool,
    ) -> Result<(), MdError> {
        if self.purpose != ScopePurpose::PrincipalAdmin
            || domain != DomainClass::Administrative
            || matches!(family, FAMILY_PRINCIPAL | FAMILY_ROLE_BINDING)
        {
            return Ok(());
        }
        let op_ok = match op {
            FamilyOp::Get => true,
            FamilyOp::Put => insert,
            FamilyOp::Scan | FamilyOp::Delete => false,
        };
        let own = family == FAMILY_ADMIN_IDEMPOTENCY
            && op_ok
            && key.is_some_and(|k| {
                self.profile_idem
                    .as_ref()
                    .is_some_and(|p| k.len() > p.len() && k.starts_with(p.as_slice()))
            });
        // SEAM-03 INV-MD-02: (S2.x-M2) an add-credential scope's one more administrative read: its own tenant's
        // TenantRecord 0x01, by exact point get (the root backfill's root check); never a range read, a write, a delete
        // or another tenant's row, and no other scope of the purpose reaches it
        let root_check = family == FAMILY_TENANT_RECORD
            && op == FamilyOp::Get
            && self
                .credential_mirror
                .as_deref()
                .is_some_and(|arm| key == Some(arm.tenant_record.as_slice()));
        if own || root_check {
            Ok(())
        } else {
            Err(violation())
        }
    }

    /// (S3.6 slice 3; SEAM-03 owner nv-stx's rulings Q2 and Q2' of 20 November 2026) The add-credential arm: under a
    /// grant-built add-credential `PrincipalAdmin` scope (`credential_mirror` is `Some`; every other scope, the user
    /// create's and the S3 CreatePrincipal's included, is unchanged), the namespace domain is closed to all but the
    /// rows the add writes and reads:
    /// - PolicyStripe `0x05`: exactly one key, the grant principal's mirror at stripe 0, by point get (`op` = `Get`);
    ///   another principal's mirror, another stripe, an NsPolicy stripe, a range read, a write or a delete is refused,
    ///   but (S2.x-M2) the one root backfill: an insert-if-absent of that key after this transaction read it absent and
    ///   read its tenant's record naming the grant principal as the Active tenant's root, its value exactly
    ///   [`backfills_root_mirror`]'s, at most once;
    /// - S3Credential `0x08` and S3CredentialById `0x45`: point get and insert-if-absent put only (`insert`); a range
    ///   read (the `0x08` scan that would enumerate the namespace's keys), an overwrite and a delete are refused;
    /// - the outbox's partition head and event (the T1 audit row's `emit`): point get and put, no range read or delete;
    /// - the commit's standalone publication marker: insert-if-absent put only;
    /// - NamespaceFence `0x0F`: point get only, its key left to [`ScopeGate::principal_admin_fence`];
    /// - every other namespace family: refused.
    ///
    /// The administrative domain is the allow and idempotency arms', and (S2.x-M2) the idempotency arm's one exception:
    /// the point get of the scope's own tenant's TenantRecord.
    // SEAM-03 INV-MD-02: (nv-stx's Q2') one locked mirror Get from the grant, inserts of the new 0x08 + 0x45, nothing else
    fn principal_admin_credential(
        &self,
        domain: DomainClass,
        family: u8,
        op: FamilyOp,
        key: Option<&[u8]>,
        insert: bool,
    ) -> Result<(), MdError> {
        let Some(arm) = self.credential_mirror.as_deref() else {
            return Ok(());
        };
        if self.purpose != ScopePurpose::PrincipalAdmin || domain != DomainClass::Namespace {
            return Ok(());
        }
        let mirror = &arm.mirror;
        let ok = match (family, op) {
            (FAMILY_POLICY_STRIPE, FamilyOp::Get) => key.is_some_and(|k| k == mirror.as_slice()),
            // SEAM-03 INV-MD-16: (S2.x-M2) the one root backfill: insert-if-absent of the grant's own mirror key, only
            // after this transaction read it absent and read its tenant's record naming the grant principal as the
            // Active tenant's root; its value is `backfills_root_mirror`'s, checked in `put`
            (FAMILY_POLICY_STRIPE, FamilyOp::Put) => {
                insert
                    && key.is_some_and(|k| k == mirror.as_slice())
                    && arm.root_read
                    && arm.mirror_absent
                    && !arm.backfilled
            }
            (FAMILY_S3_CREDENTIAL | FAMILY_S3_CREDENTIAL_BY_ID, FamilyOp::Get) => key.is_some(),
            (FAMILY_S3_CREDENTIAL | FAMILY_S3_CREDENTIAL_BY_ID, FamilyOp::Put) => {
                key.is_some() && insert
            }
            (FAMILY_OUTBOX_PARTITION_HEAD | FAMILY_OUTBOX_EVENT, FamilyOp::Get | FamilyOp::Put) => {
                key.is_some()
            }
            // the commit's standalone publication marker (`commit_placed`, as the user create's), inserted once
            (FAMILY_PUBLICATION_MARKER, FamilyOp::Put) => key.is_some() && insert,
            // the fence arm judges which 0x0F key (its one exact point get)
            (FAMILY_NAMESPACE_FENCE, FamilyOp::Get) => true,
            _ => false,
        };
        if ok { Ok(()) } else { Err(violation()) }
    }

    /// (S3.6 slice 4; SEAM-03 owner nv-stx's rulings 14a Q2 and Q3 of 20 November 2026) The revoke-credential arm:
    /// under a grant-built revoke-credential `PrincipalAdmin` scope (`credential_revoke` is `Some`; every other scope is
    /// unchanged), the namespace domain is closed to all but:
    /// - S3CredentialById `0x45`: exactly the grant credential's key, by point get, and (nv-stx's 14d A1, SEAM-03
    ///   §3.6.11 R18) ONE compare-and-set re-put of it ([`ScopeGate::reputs_by_id`]: the body read, byte for byte, at the
    ///   revision read; only the codec-moved header fields differ); never an insert, a blind put, a changed body, a
    ///   second put, a delete or a range read, never another credential's or another namespace's;
    /// - S3Credential `0x08`: exactly the key at the access key ID the `0x45` read named, by point get, and ONE
    ///   compare-and-set put of it ([`ScopeGate::revokes_credential`]: the row read, not `Revoked`, moved to `Revoked`
    ///   at generation + 1 at the revision read, nothing else changed); refused before that read, and never an insert,
    ///   a blind put, a second put, a delete, a range read or any other access key ID;
    /// - PolicyStripe `0x05`: exactly the grant principal's mirror at stripe 0, by point get; never a write;
    /// - the outbox's partition head and event (the audit row's `emit`): point get and put, no range read or delete;
    /// - NamespaceFence `0x0F`: point get only, its key left to [`ScopeGate::principal_admin_fence`];
    /// - every other namespace family, the publication marker included (the commit is self-marked): refused.
    ///
    /// `cas` is set only by [`ScopeGate::put`], for a put that [`ScopeGate::revokes_credential`] (a `0x08`) or
    /// [`ScopeGate::reputs_by_id`] (a `0x45`). The administrative domain is the allow and idempotency arms', unchanged.
    // SEAM-03 INV-MD-02: (nv-stx's 14a Q2, 14d A1) three locked point gets from the grant, one 0x08 Put and its R18
    // 0x45 re-put, nothing else
    fn principal_admin_revoke(
        &self,
        domain: DomainClass,
        family: u8,
        op: FamilyOp,
        key: Option<&[u8]>,
        cas: bool,
    ) -> Result<(), MdError> {
        if self.purpose != ScopePurpose::PrincipalAdmin || domain != DomainClass::Namespace {
            return Ok(());
        }
        let Some(arm) = self.credential_revoke.as_deref() else {
            return Ok(());
        };
        let is = |k: &Vec<u8>| key.is_some_and(|got| got == k.as_slice());
        let ok = match (family, op) {
            (FAMILY_S3_CREDENTIAL_BY_ID, FamilyOp::Get) => is(&arm.by_id),
            // SEAM-03 INV-MD-38: (nv-stx's 14d A1) the R18-coupled re-put, its body unchanged; [`ScopeGate::put`]
            // marks it written once every check passed
            (FAMILY_S3_CREDENTIAL_BY_ID, FamilyOp::Put) => {
                cas && !arm.by_id_written && is(&arm.by_id)
            }
            (FAMILY_S3_CREDENTIAL, FamilyOp::Get) => arm.credential.as_ref().is_some_and(is),
            // [`ScopeGate::put`] marks it written once every check passed
            (FAMILY_S3_CREDENTIAL, FamilyOp::Put) => {
                cas && !arm.written && arm.credential.as_ref().is_some_and(is)
            }
            (FAMILY_POLICY_STRIPE, FamilyOp::Get) => is(&arm.mirror),
            (FAMILY_OUTBOX_PARTITION_HEAD | FAMILY_OUTBOX_EVENT, FamilyOp::Get | FamilyOp::Put) => {
                key.is_some()
            }
            // the fence arm judges which 0x0F key (its one exact point get)
            (FAMILY_NAMESPACE_FENCE, FamilyOp::Get) => true,
            _ => false,
        };
        if ok { Ok(()) } else { Err(violation()) }
    }

    /// Whether this gate restricts anything (module doc).
    pub fn restricted(&self) -> bool {
        restricts(self.purpose)
    }

    /// Under `TenantInventoryRead` (S4.19 T1 slice 3): whether `key` is exactly one Principal `0x04` row homed in the
    /// scope's tenant, `header ‖ 0x04 ‖ principal_id` (16 bytes) with nothing after it. `false` with no header.
    fn inventory_row(&self, key: &[u8]) -> bool {
        let h = self.header.len();
        !self.header.is_empty()
            && key.len() == h.saturating_add(17)
            && key.starts_with(self.header.as_slice())
            && key.get(h) == Some(&FAMILY_PRINCIPAL)
    }

    /// Whether `key` is a cursor row of this scope's own consumer.
    fn own_cursor(&self, key: &[u8]) -> bool {
        self.own_cursor.as_ref().is_some_and(|p| {
            key.len() == p.len().saturating_add(2) && key.starts_with(p.as_slice())
        })
    }

    fn admit(&self, domain: DomainClass, family: u8, op: FamilyOp) -> Result<(), MdError> {
        self.live()?;
        if family_admitted(self.purpose, domain, family, op) {
            Ok(())
        } else {
            Err(violation())
        }
    }

    /// Before a point read of `R` at `key` (`get`, `get_for_update`, each key of `get_many`).
    ///
    /// # Errors
    /// `MD_SCOPE_VIOLATION` outside the purpose's set (module doc), or another consumer's cursor under `FeedDelivery`.
    // SEAM-03 INV-MD-02: a grant scope reads only the ruled families
    pub fn get<R: Record>(&self, key: &[u8]) -> Result<(), MdError> {
        self.admit(R::DOMAIN, R::FAMILY, FamilyOp::Get)?;
        self.principal_admin_fence(R::DOMAIN, R::FAMILY, Some(key))?;
        self.principal_admin_allow(R::DOMAIN, R::FAMILY, Some(key))?;
        self.principal_admin_idem(R::DOMAIN, R::FAMILY, FamilyOp::Get, Some(key), false)?;
        self.principal_admin_credential(R::DOMAIN, R::FAMILY, FamilyOp::Get, Some(key), false)?;
        self.principal_admin_revoke(R::DOMAIN, R::FAMILY, FamilyOp::Get, Some(key), false)?;
        // SEAM-03 INV-MD-02: (S4.20 P1b-3a, nv-stx5's C2) exactly one row of its row's families, under its own tenant
        // header, naming its own namespace
        if self.purpose == ScopePurpose::ProviderOwnedRead {
            return self.owned_admin_key(R::FAMILY, key);
        }
        // SEAM-03 INV-MD-02: (S4.20 P3) a provider commit reads its own actor's 0x0B rows only (a ROUTE scope's)
        if self.purpose == ScopePurpose::ProviderOwnedRecords && R::DOMAIN == DomainClass::Namespace
        {
            self.route_audit_key(R::FAMILY, key, false)?;
        }
        // SEAM-03 INV-MD-02: (S4.20 P4a, P3's storage MED) a ROUTE commit point-reads exactly the rows it may write (one
        // row of its own families under its own tenant or the system header), so storage judges each transition from
        // the stored row in the same transaction; (S4.20 P5a) a tick's commit reads only its own LevelCarry 0x18 rows
        // (a carry's fold never goes backwards) and its own namespace's correction sequence counter, the one
        // BillingSystem 0x1F row it moves, and nothing else
        if self.purpose == ScopePurpose::ProviderOwnedRecords
            && R::DOMAIN == DomainClass::Administrative
        {
            let tick_read = match R::FAMILY {
                FAMILY_LEVEL_CARRY => true,
                FAMILY_BILLING_SYSTEM => self.own_sequence_key().as_deref() == Some(key),
                _ => false,
            };
            if !self.route_scope() && !tick_read {
                return Err(violation());
            }
            return self.owned_admin_key(R::FAMILY, key);
        }
        self.own_key(R::FAMILY, key)?;
        self.profile_key(R::FAMILY, key)?;
        self.meter_key(R::FAMILY, key)?;
        // (S4.20 P1b-2a) a registration reads its own consumer's rows only
        let own_only =
            self.moves_own_cursor() || self.purpose == ScopePurpose::OutboxConsumerRegister;
        if own_only && R::FAMILY == FAMILY_OUTBOX_CONSUMER && !self.own_cursor(key) {
            return Err(violation());
        }
        // SEAM-03 INV-MD-02: (S3.9 slice 5b B2, nv-stx5's ruling (1)) the mint reads exactly its event's row, never
        // another event of the partition
        if self.purpose == ScopePurpose::JobRequestedMint
            && R::FAMILY == FAMILY_OUTBOX_EVENT
            && self.mint_event.as_deref() != Some(key)
        {
            return Err(violation());
        }
        // SEAM-03 INV-MD-30: (S3.7 task 4a) a delivery reads partition 0's head only, the one its audit emit moves;
        // (S4.32 S6r PR C) and so does the protection audit, whose one read this is
        if matches!(
            self.purpose,
            ScopePurpose::FeedDelivery | ScopePurpose::ProtectionAudit
        ) && R::FAMILY == FAMILY_OUTBOX_PARTITION_HEAD
            && !self.partition_zero(R::FAMILY, key)
        {
            return Err(violation());
        }
        Ok(())
    }

    /// Under `OutboxConsumerRegister` (S4.20 P1b-2a): whether writing `v` at `key` with `expected` is exactly the
    /// insert-if-absent of a fresh row of the scope's own consumer: its own cursor key, `expected` `Some(None)`, and a
    /// value naming that consumer at `acked_order` 0.
    fn registers<R: Record>(&self, key: &[u8], v: &R, expected: Option<Option<u64>>) -> bool {
        let Some(own) = self.register_consumer.as_deref() else {
            return false;
        };
        expected == Some(None)
            && self.own_cursor(key)
            && cursor_of(v).is_some_and(|c| c.consumer_id == own && c.acked_order == 0)
    }

    /// Under `ProtectionAudit` (S4.32 S6r PR C): a write of `v` (`R`) at `key` (already checked to be this scope's
    /// namespace and an admitted family) that is the transaction's one outbox emit: the insert into partition 0 of one
    /// `audit.required` event of kind `top.protection.rows_lost` by the system actor `storage`, and partition 0's head
    /// moved by compare-and-set; each once.
    fn rows_lost_write<R: Record>(
        &mut self,
        key: &[u8],
        v: &R,
        expected: Option<Option<u64>>,
    ) -> Result<(), MdError> {
        let done = self.rows_lost.as_deref().copied().unwrap_or_default();
        match R::FAMILY {
            // SEAM-03 INV-MD-31: the head moves only by compare-and-set at the revision read, never a blind put; once;
            // (nv-stx-6e's L1) from the head this transaction read, by exactly one order (its one event)
            FAMILY_OUTBOX_PARTITION_HEAD => {
                let advanced = match (done.head_read, head_of(v)) {
                    (Some(Some((was, revision))), Some(new)) => {
                        expected == Some(revision) && was.checked_add(1) == Some(new.next_order)
                    }
                    _ => false,
                };
                if !advanced || !self.partition_zero(R::FAMILY, key) || done.head {
                    return Err(violation());
                }
                self.rows_lost_mut().head = true;
                Ok(())
            }
            FAMILY_OUTBOX_EVENT => {
                // SEAM-03 INV-MD-02: inserted, never overwritten; partition 0; one event per transaction, of the one kind
                // SEAM-03 INV-MD-31: (S4.32 S5, nv-stx-6e's #3770 MED-1) at the order the head this transaction read
                // gives next, in the key and the body alike, so the T1 sealer's gap-free run never stalls on it
                let next = match done.head_read {
                    Some(Some((next, _))) => Some(next),
                    _ => None,
                };
                let at_head = next.is_some_and(|n| self.event_order(key) == Some(n));
                if expected != Some(None)
                    || !self.partition_zero(R::FAMILY, key)
                    || done.event
                    || !at_head
                    || !outbox_of(v)
                        .is_some_and(|e| Some(e.commit_order) == next && rows_lost_event(&e))
                {
                    return Err(violation());
                }
                self.rows_lost_mut().event = true;
                Ok(())
            }
            _ => Err(violation()),
        }
    }

    /// (S4.20 P3) Whether this is a ROUTE commit's scope: `ProviderOwnedRecords` naming the dispatch's actor (its own
    /// 0x0B prefix is set only then).
    fn route_scope(&self) -> bool {
        self.purpose == ScopePurpose::ProviderOwnedRecords && self.profile_idem.is_some()
    }

    /// (S4.20 P5a) The whole key of the scope's own namespace's correction sequence counter: BillingSystem `0x1F` kind 1,
    /// `tenant ‖ "INV-UC" ‖ namespace` (SEAM-25 §3.24); `None` without provider-owned rows.
    fn own_sequence_key(&self) -> Option<Vec<u8>> {
        let o = self.owned.as_deref()?;
        let mut k =
            crate::key::KeyBuf::administrative(AdminScope::System, FAMILY_BILLING_SYSTEM).ok()?;
        k.u8(1)
            .esc(&[&o.tenant[..], CORRECTION_SEQUENCE_PREFIX, &o.namespace[..]].concat());
        k.finish().ok()
    }

    /// (S4.20 P5a c6, nv-stx5's M1 on #4138) Whether `key` (a BillingSystem `0x1F` key already checked by
    /// `owned_admin_key`) is one a TICK scope may write: exactly [`Self::own_sequence_key`], or a row strictly under
    /// `system header ‖ 0x1F ‖ correction_index_prefix(own tenant, own namespace)` (its own namespace's index rows).
    fn own_correction_row(&self, key: &[u8]) -> bool {
        let Some(o) = self.owned.as_deref() else {
            return false;
        };
        if self.own_sequence_key().as_deref() == Some(key) {
            return true;
        }
        let mut p = o.system_header.clone();
        p.push(FAMILY_BILLING_SYSTEM);
        p.extend_from_slice(&crate::authority::correction_index_prefix(
            &o.tenant,
            &o.namespace,
        ));
        key.len() > p.len() && key.starts_with(&p)
    }

    /// (S4.20 P4a) The `doc_kind` byte of a BillingDocument `0x1E` `key` already checked to be this scope's own row
    /// (`owned_admin_key`): the byte after its tenant header and family.
    fn billing_doc_kind(&self, key: &[u8]) -> Option<u8> {
        let o = self.owned.as_deref()?;
        key.get(o.header.len().checked_add(1)?).copied()
    }

    /// (S4.20 P5a c3) Whether `key` (a BillingDocument `0x1E` key already checked to be this scope's own tenant's row) is
    /// one a TICK scope (purpose 47, no actor) may insert: an intake-made reconciliation, doc_kind 4, whose key names
    /// the scope's own namespace (`4 ‖ namespace_id ‖ reconciliation_id`, the registry's `invoice_id` slot).
    fn tick_reconciliation(&self, key: &[u8]) -> bool {
        let Some(o) = self.owned.as_deref() else {
            return false;
        };
        self.purpose == ScopePurpose::ProviderOwnedRecords
            && self.profile_idem.is_none()
            && self.billing_doc_kind(key) == Some(BILLING_DOC_RECONCILIATION)
            && crate::families::tuple_id(key, "invoice_id").ok() == Some(Some(o.namespace))
    }

    /// (S4.20 P4a, nv-stx5's L1 on #4059) Under a ROUTE scope: a write of `v` (`R`) at `key` (already checked by
    /// `route_audit_key`) that is the transaction's one T1 emit, held as [`Self::rows_lost_write`] holds the protection
    /// audit's: partition 0's head moved once by compare-and-set at the revision read, by exactly one order; one
    /// `audit.required` event inserted into partition 0 at the order that head read gives next, in key and body alike.
    fn route_emit_write<R: Record>(
        &mut self,
        key: &[u8],
        v: &R,
        expected: Option<Option<u64>>,
    ) -> Result<(), MdError> {
        let done = self.rows_lost.as_deref().copied().unwrap_or_default();
        match R::FAMILY {
            FAMILY_OUTBOX_PARTITION_HEAD => {
                let advanced = match (done.head_read, head_of(v)) {
                    (Some(Some((was, revision))), Some(new)) => {
                        expected == Some(revision) && was.checked_add(1) == Some(new.next_order)
                    }
                    _ => false,
                };
                if !advanced || !self.partition_zero(R::FAMILY, key) || done.head {
                    return Err(violation());
                }
                self.rows_lost_mut().head = true;
                Ok(())
            }
            FAMILY_OUTBOX_EVENT => {
                let next = match done.head_read {
                    Some(Some((next, _))) => Some(next),
                    _ => None,
                };
                let at_head = next.is_some_and(|n| self.event_order(key) == Some(n));
                let audit = event_type(EventClass::AuditRequired);
                if expected != Some(None)
                    || !self.partition_zero(R::FAMILY, key)
                    || done.event
                    || !at_head
                    || !outbox_of(v)
                        .is_some_and(|e| Some(e.commit_order) == next && e.r#type == audit)
                {
                    return Err(violation());
                }
                self.rows_lost_mut().event = true;
                Ok(())
            }
            _ => Err(violation()),
        }
    }

    /// Whether the purpose moves its own consumer's cursor forward from the value it read, by compare-and-set at the
    /// revision read: `FeedDelivery` (S6.25 (F)), (S4.20 P1b-1) `ProviderOwnedRecords` and (B5-18 M1)
    /// `NamespaceAuditSeal`.
    fn moves_own_cursor(&self) -> bool {
        matches!(
            self.purpose,
            ScopePurpose::FeedDelivery
                | ScopePurpose::ProviderOwnedRecords
                | ScopePurpose::NamespaceAuditSeal
        )
    }

    /// Under `ProviderOwnedRecords` (S4.20 P1b-1): `key` of administrative `family` is exactly one row of a family the
    /// scope's table row lists, under its own tenant header, naming its own namespace (nv-stx5's B2, B3).
    /// (S4.20 P3 prerequisite) A tenant-scope family's key (its tuple names no namespace) is under the own tenant header,
    /// a system-scope family's under the system header (`crate::authority::owned_key_scope`).
    fn owned_admin_key(&self, family: u8, key: &[u8]) -> Result<(), MdError> {
        use crate::authority::OwnedKeyScope;
        let Some(o) = self.owned.as_deref() else {
            return Err(violation());
        };
        let under = |header: &[u8]| {
            key.starts_with(header)
                && key.get(header.len()) == Some(&family)
                && crate::families::validate_key(key).is_ok()
        };
        // SEAM-03 INV-MD-02: (S4.20 P3 prerequisite) each row as the registry scopes its family: its own namespace's, its
        // own tenant's, or the system's; never another tenant's
        let scoped = match crate::authority::owned_key_scope(family) {
            Some(OwnedKeyScope::Namespace(_)) => {
                under(&o.header)
                    && crate::families::tuple_id(key, "namespace_id").ok()
                        == Some(Some(o.namespace))
            }
            Some(OwnedKeyScope::Tenant) => under(&o.header),
            Some(OwnedKeyScope::System) => under(&o.system_header),
            None => false,
        };
        if o.families.contains(&family) && scoped {
            Ok(())
        } else {
            Err(violation())
        }
    }

    /// Under `ProviderOwnedRead` (S4.20 P1b-3a): `range` reads administrative `family` of its row only, inside
    /// `[P, strinc(P))` with `P = header ‖ family ‖ lead`, the lead running through the family's `namespace_id`, which
    /// is the scope's own; the range is not empty (nv-stx5's C2).
    // SEAM-03 INV-MD-07: (nv-stx5's C2) a provider's range read never leaves its own namespace's rows of one family
    fn owned_range(&self, family: u8, range: &KeyRange) -> Result<(), MdError> {
        let Some(o) = self.owned.as_deref() else {
            return Err(violation());
        };
        let lead = match crate::authority::owned_key_scope(family) {
            Some(crate::authority::OwnedKeyScope::Namespace(lead)) => lead,
            // SEAM-03 INV-MD-07: (S4.20 P3 prerequisite) a tenant-scope family's range stays inside its own tenant's
            // `header ‖ family` (one tenant's invoices); a system-scope family is never range-read
            Some(crate::authority::OwnedKeyScope::Tenant) => {
                let mut fam = o.header.clone();
                fam.push(family);
                let Ok(limit) = crate::key::strinc(&fam) else {
                    return Err(violation());
                };
                let ok = o.families.contains(&family)
                    && range.start.starts_with(&fam)
                    && range.end.as_slice() <= limit.as_slice()
                    && range.start < range.end;
                return if ok { Ok(()) } else { Err(violation()) };
            }
            // SEAM-03 INV-MD-07: (S4.20 P5a c4, review MED-1) a system-scope family is never range-read, but for exactly
            // one range: the scope's own namespace's BillingSystem 0x1F correction index rows under the system header
            Some(crate::authority::OwnedKeyScope::System) if family == FAMILY_BILLING_SYSTEM => {
                let mut p = o.system_header.clone();
                p.push(family);
                p.extend_from_slice(&crate::authority::correction_index_prefix(
                    &o.tenant,
                    &o.namespace,
                ));
                let Ok(limit) = crate::key::strinc(&p) else {
                    return Err(violation());
                };
                let ok = o.families.contains(&family)
                    && range.start.starts_with(&p)
                    && range.end.as_slice() <= limit.as_slice()
                    && range.start < range.end;
                return if ok { Ok(()) } else { Err(violation()) };
            }
            _ => return Err(violation()),
        };
        let fam_len = o.header.len().saturating_add(1);
        let (Some(ns_at), Some(lead_end)) = (
            fam_len.checked_add(lead.start),
            fam_len.checked_add(lead.end),
        ) else {
            return Err(violation());
        };
        let Some(prefix) = range.start.get(..lead_end) else {
            return Err(violation());
        };
        let Ok(limit) = crate::key::strinc(prefix) else {
            return Err(violation());
        };
        let ok = o.families.contains(&family)
            && prefix.starts_with(o.header.as_slice())
            && prefix.get(o.header.len()) == Some(&family)
            && prefix.get(ns_at..) == Some(o.namespace.as_slice())
            && range.end.as_slice() <= limit.as_slice()
            && range.start < range.end;
        if ok { Ok(()) } else { Err(violation()) }
    }

    /// (S4.20 P3) Under `ProviderOwnedRecords`, a namespace key of the families a ROUTE commit audits with: an
    /// Idempotency `0x0B` key is one of the scope's own actor's (`profile_idem`, set for a ROUTE scope only); a write
    /// (`put`) of partition 0's head and any of its events needs a ROUTE scope; every key sits under the scope's own
    /// namespace header and names its family. Cursor rows and head reads keep their own rules (`Ok`).
    fn route_audit_key(&self, family: u8, key: &[u8], put: bool) -> Result<(), MdError> {
        let route = self.profile_idem.is_some();
        let under = !self.header.is_empty()
            && key.starts_with(self.header.as_slice())
            && key.get(self.header.len()) == Some(&family);
        let ok = match family {
            FAMILY_IDEMPOTENCY => {
                under
                    && self
                        .profile_idem
                        .as_ref()
                        .is_some_and(|p| key.len() > p.len() && key.starts_with(p.as_slice()))
            }
            FAMILY_OUTBOX_PARTITION_HEAD if put => {
                route && under && self.partition_zero(family, key)
            }
            FAMILY_OUTBOX_EVENT => route && under && self.partition_zero(family, key),
            _ => true,
        };
        if ok { Ok(()) } else { Err(violation()) }
    }

    /// Whether `key` (of `family`, already checked to be this scope's) is outbox partition 0's head or an event in
    /// partition 0 (`OutboxEventDraft::partition` 0, the namespace-level partition).
    fn partition_zero(&self, family: u8, key: &[u8]) -> bool {
        let tail = key
            .get(self.header.len().saturating_add(1)..)
            .unwrap_or_default();
        match family {
            FAMILY_OUTBOX_PARTITION_HEAD => tail == PROFILE_PARTITION,
            FAMILY_OUTBOX_EVENT => tail.len() > 2 && tail.starts_with(&PROFILE_PARTITION),
            _ => false,
        }
    }

    /// The commit order an outbox event `key` (already checked to be this scope's) names: the big-endian `u64` after
    /// its partition (`OutboxEventKey`); `None` for a key too short to hold one.
    fn event_order(&self, key: &[u8]) -> Option<u64> {
        let at = self.header.len().saturating_add(3);
        let bytes = key.get(at..at.checked_add(8)?)?;
        Some(u64::from_be_bytes(bytes.try_into().ok()?))
    }

    /// Under `FeedDelivery` (S3.7 task 4a): a write of `v` (`R`) at `key` that belongs to the one outbox write a job
    /// step may make. A Job `0x82` put is recorded when it moves the job from a state this transaction read as
    /// non-terminal to a terminal one; an outbox event is admitted only as the insert into partition 0 of one
    /// `audit.required` event of kind `ext.job.finished` by the system actor, whose JobId is recorded; the head of
    /// partition 0 moves only by compare-and-set. [`Self::marker`] pairs the event with the move at commit.
    fn feed_write<R: Record>(
        &mut self,
        key: &[u8],
        v: &R,
        expected: Option<Option<u64>>,
    ) -> Result<(), MdError> {
        match R::FAMILY {
            FAMILY_JOB if R::DOMAIN == DomainClass::Namespace => {
                let read = self
                    .feed_audit
                    .as_deref()
                    .map(|a| a.jobs_read.as_slice())
                    .unwrap_or_default()
                    .iter()
                    .find(|(k, _)| k.as_slice() == key)
                    .and_then(|(_, s)| *s)
                    .and_then(JobState::from_code);
                let new = job_of(v);
                if let (Some(was), Some(j)) = (read, new)
                    && !terminal(was)
                    && JobState::from_code(j.state).is_some_and(terminal)
                {
                    self.feed_audit_mut().job_ended = Some(j.job_id);
                }
                Ok(())
            }
            // SEAM-03 INV-MD-31: the head moves only by compare-and-set at the revision read, never a blind put
            FAMILY_OUTBOX_PARTITION_HEAD => {
                if expected.is_none() || !self.partition_zero(R::FAMILY, key) {
                    return Err(violation());
                }
                self.feed_audit_mut().head_moved = true;
                Ok(())
            }
            FAMILY_OUTBOX_EVENT => {
                // SEAM-03 INV-MD-02: inserted, never overwritten; partition 0; one event per transaction
                if expected != Some(None)
                    || !self.partition_zero(R::FAMILY, key)
                    || self
                        .feed_audit
                        .as_deref()
                        .is_some_and(|a| a.job_audited.is_some())
                {
                    return Err(violation());
                }
                let job = outbox_of(v)
                    .and_then(|e| job_finished_of(&e))
                    .ok_or_else(violation)?;
                self.feed_audit_mut().job_audited = Some(job);
                Ok(())
            }
            _ => Ok(()),
        }
    }

    /// After a point read of `R` at `key` answered `got`: a `FeedDelivery` gate remembers each own cursor row's value,
    /// the base its compare-and-set must move forward from.
    pub fn read<R: Record>(&mut self, key: &[u8], got: Option<&Versioned<R>>) {
        // (S2.x-M2) an add-credential gate remembers whether its mirror read answered absent, and whether its tenant's
        // record read named the grant principal as the Active tenant's root: the root backfill's two preconditions
        if let Some(arm) = self.credential_mirror.as_deref_mut() {
            if R::DOMAIN == DomainClass::Namespace
                && R::FAMILY == FAMILY_POLICY_STRIPE
                && key == arm.mirror.as_slice()
            {
                arm.mirror_absent = got.is_none();
            } else if R::DOMAIN == DomainClass::Administrative
                && R::FAMILY == FAMILY_TENANT_RECORD
                && key == arm.tenant_record.as_slice()
            {
                // SEAM-14 INV-AUZ-15: the root comes from the scope's own tenant's record (Active, naming exactly this
                // principal), never from the route or a field
                arm.root_read = got
                    .and_then(|v| tenant_record_of(&v.record))
                    .is_some_and(|t| {
                        t.state == crate::records::tenant_record::TENANT_ACTIVE
                            && t.tenant_id.as_slice() == arm.tenant.as_bytes().as_slice()
                            && t.root_principal.as_slice() == arm.principal.as_bytes().as_slice()
                    });
            }
            return;
        }
        // (S3.6 slice 4) a revoke gate learns its one 0x08 key from its grant credential's 0x45 read, and remembers that
        // 0x08 row as read: its compare-and-set's base
        if R::DOMAIN == DomainClass::Namespace
            && let Some(arm) = self.credential_revoke.as_deref_mut()
        {
            if R::FAMILY == FAMILY_S3_CREDENTIAL_BY_ID && key == arm.by_id.as_slice() {
                // SEAM-03 INV-MD-02: built by the codec under the scope's namespace; an absent, undecodable or
                // malformed access key ID leaves no 0x08 reachable
                let read = got.and_then(|v| by_id_of(&v.record).map(|b| (b, v.revision)));
                arm.credential = read.as_ref().and_then(|(b, _)| {
                    S3CredentialKey {
                        access_key_id: b.access_key_id.clone(),
                    }
                    .encode_in(&arm.ns)
                    .ok()
                });
                // SEAM-03 INV-MD-38: (nv-stx's 14d A1) the body its one R18 re-put must carry unchanged
                arm.by_id_seen = read;
                arm.seen = None;
            } else if R::FAMILY == FAMILY_S3_CREDENTIAL && arm.credential.as_deref() == Some(key) {
                arm.seen = got.and_then(|v| credential_of(&v.record).map(|b| (b, v.revision)));
            }
            return;
        }
        // (S4.21 task 5) an LbAdapter gate remembers each 0x0B row it point-read: the retention bound's delete base
        if self.purpose == ScopePurpose::LbAdapter
            && R::DOMAIN == DomainClass::Namespace
            && R::FAMILY == FAMILY_IDEMPOTENCY
        {
            let seen = got.and_then(|v| idempotency_of(&v.record));
            self.meter_rows.retain(|(k, _)| k.as_slice() != key);
            self.meter_rows.push((key.to_vec(), seen));
            return;
        }
        // (S4.19 T3) a BudgetGrantAdmin gate remembers each 0x0A and 0x13 row's revision: a compare-and-set's base
        if let Some(b) = &mut self.budget {
            let body = got.and_then(|v| budget_body(&v.record));
            b.read(R::FAMILY, key, got.map(|v| v.revision), body);
            return;
        }
        // (S4.21 cluster logout) a ClusterSessionRevoke gate remembers each 0x28 row it point-read: the revoke's base
        if self.purpose == ScopePurpose::ClusterSessionRevoke && R::FAMILY == FAMILY_SESSION {
            let seen = got.and_then(|v| session_of(&v.record).map(|s| (s, v.revision)));
            self.sessions.retain(|(k, _)| k.as_slice() != key);
            self.sessions.push((key.to_vec(), seen));
            return;
        }
        // (CT-AUZ-34) a BindingAdmin gate remembers each 0x44 row it point-read: a claim's base
        if self.purpose == ScopePurpose::BindingAdmin
            && R::DOMAIN == DomainClass::Namespace
            && R::FAMILY == FAMILY_DESTINATION_GRANT
        {
            let seen = got.and_then(|v| grant_of(&v.record).map(|g| (g, v.revision)));
            self.grant_rows.retain(|(k, _)| k.as_slice() != key);
            self.grant_rows.push((key.to_vec(), seen));
            return;
        }
        // (S4.7 slice 5) a RoleBindingAdmin gate remembers each 0x43 row it point-read: a revoke's base
        if self.purpose == ScopePurpose::RoleBindingAdmin
            && R::FAMILY == FAMILY_NAMESPACE_ROLE_BINDING
        {
            let seen = got.and_then(|v| binding_of(&v.record).map(|b| (b, v.revision)));
            self.bindings.retain(|(k, _)| k.as_slice() != key);
            self.bindings.push((key.to_vec(), seen));
            return;
        }
        // (S4.19 T3) a BucketOwnershipAdmin gate remembers each 0x03 / 0x02 row it point-read: an owner move's base
        if let Some(o) = self.ownership.as_mut()
            && matches!(R::FAMILY, FAMILY_BUCKET_RECORD | FAMILY_BUCKET_NAME_CATALOG)
        {
            let seen = got.and_then(|v| {
                let mut body = Vec::new();
                v.record
                    .encode_body(&mut body)
                    .ok()
                    .map(|()| (body, v.revision))
            });
            o.rows.retain(|(k, _)| k.as_slice() != key);
            o.rows.push((key.to_vec(), seen));
            return;
        }
        // (S4.18 T2-1b) a BackupTicket gate remembers each 0xB0 row it point-read: a write's only base; (S4.18 T4-1b)
        // and a RestoreAdmin gate
        if ticketed(self.purpose) && R::FAMILY == FAMILY_BACKUP_RECORD {
            self.ticket_rows.retain(|(k, _)| k.as_slice() != key);
            self.ticket_rows
                .push((key.to_vec(), got.map(|v| v.revision)));
            return;
        }
        // (S4.32 S6r PR C, nv-stx-6e's L1) a ProtectionAudit gate remembers partition 0's head as read: the base its one
        // compare-and-set must advance by one; (S4.20 P4a, nv-stx5's L1 on #4059) and so does a ROUTE commit's gate
        if (self.purpose == ScopePurpose::ProtectionAudit || self.route_scope())
            && R::DOMAIN == DomainClass::Namespace
            && R::FAMILY == FAMILY_OUTBOX_PARTITION_HEAD
            && self.partition_zero(R::FAMILY, key)
        {
            let read = match got {
                None => Some((1, None)),
                Some(v) => head_of(&v.record).map(|h| (h.next_order, Some(v.revision))),
            };
            self.rows_lost_mut().head_read = Some(read);
            return;
        }
        // (S3.7 task 4a) a FeedDelivery gate remembers each Job 0x82 row it point-read: the base of a terminal move
        if self.purpose == ScopePurpose::FeedDelivery
            && R::DOMAIN == DomainClass::Namespace
            && R::FAMILY == FAMILY_JOB
        {
            let seen = got.and_then(|v| job_of(&v.record)).map(|j| j.state);
            let a = self.feed_audit_mut();
            a.jobs_read.retain(|(k, _)| k.as_slice() != key);
            a.jobs_read.push((key.to_vec(), seen));
            return;
        }
        if !self.moves_own_cursor() || R::FAMILY != FAMILY_OUTBOX_CONSUMER {
            return;
        }
        let seen = got.and_then(|v| cursor_of(&v.record).map(|c| (c.acked_order, v.revision)));
        self.cursors.retain(|(k, _)| k.as_slice() != key);
        self.cursors.push((key.to_vec(), seen));
    }

    /// Before a range read of namespace-domain `family`.
    ///
    /// # Errors
    /// `MD_SCOPE_VIOLATION` outside the purpose's set.
    pub fn scan(&self, family: u8) -> Result<(), MdError> {
        // SEAM-03 INV-MD-02: (S2.7 task 3) a BindingAdmin range read is bounded to its bucket: only `scan_range` sees
        // the bounds, so every named range read is refused; (S85) a BindingState range read likewise
        // (S4.18 T4-3e) and a restore scope's reservation range read, bounded to its own namespace's namespace scope
        if matches!(
            self.purpose,
            ScopePurpose::BindingAdmin
                | ScopePurpose::BindingState
                | ScopePurpose::RestoreAdmin
                | ScopePurpose::RestoreStage
        ) {
            return Err(violation());
        }
        self.admit(DomainClass::Namespace, family, FamilyOp::Scan)?;
        // SEAM-03 INV-MD-02: (S3.6 slice 3) an add-credential scope range-reads nothing, by name either
        self.principal_admin_credential(
            DomainClass::Namespace,
            family,
            FamilyOp::Scan,
            None,
            false,
        )?;
        // SEAM-03 INV-MD-02: (S3.6 slice 4) nor a revoke scope
        self.principal_admin_revoke(DomainClass::Namespace, family, FamilyOp::Scan, None, false)
    }

    /// Before a typed range read of `R` (`GuardedTxn::scan`), by the record's own domain and family. Its bounds are
    /// built by the codec under the transaction's own scope (INV-MD-07), so the namespace needs no key check here.
    ///
    /// # Errors
    /// `MD_SCOPE_VIOLATION` outside the purpose's set.
    // SEAM-03 INV-MD-02: a grant scope range-reads only the ruled families, through `scan` as through the named reads
    pub fn scan_of<R: Record>(&self) -> Result<(), MdError> {
        // SEAM-03 INV-MD-07: (B5-18 M1, nv-stx5's condition) the audit sealer range-reads only through the named reads
        // whose bounds `scan_range` checks; a typed scan's bounds are not checked here, so it is refused
        if self.purpose == ScopePurpose::NamespaceAuditSeal {
            return Err(violation());
        }
        // SEAM-03 INV-MD-02: (S2.7 task 3) a BindingAdmin range read needs its bounds checked (`scan_range`); a
        // transaction that asks without them is refused, never widened to the namespace; (S85) BindingState likewise;
        // (S4.20 P1b-3a) as a provider's read, whose bounds `scan_range` checks against its namespace's lead
        if matches!(
            self.purpose,
            ScopePurpose::BindingAdmin
                | ScopePurpose::BindingState
                | ScopePurpose::ProviderOwnedRead
        ) {
            return Err(violation());
        }
        // SEAM-03 INV-MD-02: (S3.6 task 1 list) an InstallationAdmin range read of its installations needs its bounds
        // checked (`scan_range`); one asked without them is refused, never widened
        if self.purpose == ScopePurpose::InstallationAdmin
            && R::FAMILY == FAMILY_TENANT_INSTALLATION
        {
            return Err(violation());
        }
        // SEAM-03 INV-MD-02: (S4.19 T1 slice 3, nv-stx5's yes, 18 Nov, purpose 42, C2) an inventory range read needs its
        // bounds checked (`scan_range`); one asked without them is refused, never widened; (S4.10 P2 (a)) likewise a
        // CredentialReset scope's
        if matches!(
            self.purpose,
            ScopePurpose::TenantInventoryRead | ScopePurpose::CredentialReset
        ) {
            return Err(violation());
        }
        // SEAM-03 INV-MD-02: (S4.19 T1 slice 5, purpose 44) the system inventory's range read needs its bounds checked
        // (`scan_range`); one asked without them is refused, never widened
        if self.purpose == ScopePurpose::SystemInventoryRead {
            return Err(violation());
        }
        // SEAM-03 INV-MD-02: (S4.18 T4-3e) a restore scope's reservation range read needs its bounds checked
        // (`scan_range`: its own namespace's namespace scope only); one asked without them is refused, never widened
        if matches!(
            self.purpose,
            ScopePurpose::RestoreAdmin | ScopePurpose::RestoreStage
        ) {
            return Err(violation());
        }
        self.admit(R::DOMAIN, R::FAMILY, FamilyOp::Scan)?;
        self.principal_admin_fence(R::DOMAIN, R::FAMILY, None)?;
        self.principal_admin_allow(R::DOMAIN, R::FAMILY, None)?;
        self.principal_admin_idem(R::DOMAIN, R::FAMILY, FamilyOp::Scan, None, false)?;
        self.principal_admin_credential(R::DOMAIN, R::FAMILY, FamilyOp::Scan, None, false)?;
        self.principal_admin_revoke(R::DOMAIN, R::FAMILY, FamilyOp::Scan, None, false)?;
        // SEAM-03 INV-MD-02: (S4.2-B) only a tenant target's role check range-reads the System 0x06 rows (the codec
        // builds its bounds under the System header alone); a namespace target's scope never does
        if self.purpose == ScopePurpose::LimitsAdmin
            && R::DOMAIN == DomainClass::Administrative
            && R::FAMILY == FAMILY_ROLE_BINDING
            && !self.limits_tenant
        {
            return Err(violation());
        }
        // SEAM-03 INV-MD-02: (S4.19 T3 orchestration) only a NAMESPACE target's LimitsAdmin scope range-reads its own
        // namespace's GrantInstance 0x62 rows (the codec builds the bounds under its namespace header); a tenant target
        // never does
        if self.purpose == ScopePurpose::LimitsAdmin
            && R::FAMILY == FAMILY_GRANT_INSTANCE
            && !self.limits_ns
        {
            return Err(violation());
        }
        Ok(())
    }

    /// (S1.18 (C)) Before a range read of `R` over `range`: the family's range read must be admitted, and under an
    /// Administrative audit purpose both bounds must lie inside ONE partition of `R`'s family under the scope's own
    /// header, `[P, strinc(P)]` with `P = header ‖ FAMILY ‖ u16(partition)`, and the range must not be empty. (B5-18
    /// M1) The same rule under `NamespaceAuditSeal`, over its namespace header: OutboxEvent `0x70` in one partition
    /// (`P = header ‖ 0x70 ‖ u16(partition)`), AuditBatch `0x90` in one T1 partition (`P = header ‖ 0x90 ‖ u8(T1) ‖
    /// u16(partition)`), the partition below `OUTBOX_PARTITIONS`. (S2.7 task 3) Under `BindingAdmin` (nv-stx5's
    /// condition 1) both bounds lie inside the scope's bucket's `0x80` prefix (`start` under it, `end` no later than
    /// its end). (S4.19 T1 slice 2, C5 (a)) Under `LimitsAdmin`, family-generic: a namespace target's range lies inside
    /// its own `header ‖ R::FAMILY` prefix and is not empty; a tenant target's is refused.
    ///
    /// # Errors
    /// `MD_SCOPE_VIOLATION` outside the purpose's set, or for an unbounded, empty or foreign-prefix range.
    // SEAM-03 INV-MD-02: (nv-stx5's condition 1) a scan's prefix is checked against the gate's scope, never the caller's
    // SEAM-03 INV-MD-07: (nv-stx5's condition 1) every audit scan is bounded to the scope's own partition prefix
    pub fn scan_range<R: Record>(&self, range: &KeyRange) -> Result<(), MdError> {
        self.admit(R::DOMAIN, R::FAMILY, FamilyOp::Scan)?;
        self.principal_admin_fence(R::DOMAIN, R::FAMILY, None)?;
        self.principal_admin_allow(R::DOMAIN, R::FAMILY, None)?;
        self.principal_admin_idem(R::DOMAIN, R::FAMILY, FamilyOp::Scan, None, false)?;
        self.principal_admin_credential(R::DOMAIN, R::FAMILY, FamilyOp::Scan, None, false)?;
        self.principal_admin_revoke(R::DOMAIN, R::FAMILY, FamilyOp::Scan, None, false)?;
        if self.purpose == ScopePurpose::BudgetGrantAdmin
            && R::DOMAIN == DomainClass::Infrastructure
            && R::FAMILY == FAMILY_INFRA_AUDIT_BATCH
        {
            // SEAM-03 INV-MD-07: (OD-TEL-24 follow-up, nv-stx5's condition 3) the append's newest-batch read is exactly
            // partition 0's 0x14 range, pinned by the gate from the constant: another partition, a widened or narrowed
            // range never reaches the store (checked before `scan_of`, whose family rule passes it)
            return match &self.budget {
                Some(b) => b.batch_scan(range),
                None => Err(violation()),
            };
        }
        if self.purpose == ScopePurpose::CredentialReset {
            // SEAM-03 INV-MD-07: (S4.10 P2 (a), nv-stx7's condition (a2)) exactly its target's whole 0x25 prefix under its
            // own tenant: another principal, home, family, a narrowed or a widened range never reaches the store
            let Some(&(t, p)) = self.reset_target.as_deref() else {
                return Err(violation());
            };
            let mut k =
                crate::key::KeyBuf::administrative(AdminScope::Tenant(t), FAMILY_LOCAL_CREDENTIAL)?;
            k.id(&p)?;
            let prefix = k.as_bytes().to_vec();
            let exact = R::FAMILY == FAMILY_LOCAL_CREDENTIAL
                && range.start == prefix
                && range.end == crate::key::strinc(&prefix)?;
            return if exact { Ok(()) } else { Err(violation()) };
        }
        if self.purpose == ScopePurpose::BindingAdmin {
            // SEAM-03 INV-MD-02: a BindingAdmin scope range-reads its own bucket's binding rows only
            let Some((prefix, _)) = &self.binding else {
                return Err(violation());
            };
            let end = crate::key::strinc(prefix)?;
            if R::FAMILY != FAMILY_PLUGIN_BINDING
                || !range.start.starts_with(prefix.as_slice())
                || range.end.as_slice() > end.as_slice()
            {
                return Err(violation());
            }
            return Ok(());
        }
        if self.purpose == ScopePurpose::ProviderOwnedRead {
            return self.owned_range(R::FAMILY, range);
        }
        if self.purpose == ScopePurpose::BindingState {
            // SEAM-03 INV-MD-07: (S85) the Active check's range starts at the scope's own binding and ends inside its
            // bucket's 0x80 prefix: never another bucket's rows, never a range that starts at another binding
            let Some((own, _)) = &self.binding else {
                return Err(violation());
            };
            // the binding's prefix less its 16-byte binding_id: the bucket's 0x80 prefix
            let bucket = own.get(..own.len().saturating_sub(16)).unwrap_or_default();
            let end = crate::key::strinc(bucket)?;
            if R::FAMILY != FAMILY_PLUGIN_BINDING
                || !range.start.starts_with(own.as_slice())
                || range.end.as_slice() > end.as_slice()
                || range.start >= range.end
            {
                return Err(violation());
            }
            return Ok(());
        }
        if self.purpose == ScopePurpose::InstallationAdmin
            && R::FAMILY == FAMILY_TENANT_INSTALLATION
        {
            // SEAM-03 INV-MD-02: (S3.6 task 1 list, nv-stx5's yes, 18 Nov; condition C1) both bounds inside the scope
            // tenant's own installation prefix `header ‖ 0x07`, built by the gate from the verified scope, and a
            // non-empty range; checked before the audit branch, whose partition rule is the audit families' only
            let Some(prefix) = &self.installations else {
                return Err(violation());
            };
            let end = crate::key::strinc(prefix)?;
            if !range.start.starts_with(prefix.as_slice())
                || range.end.as_slice() > end.as_slice()
                || range.start >= range.end
            {
                return Err(violation());
            }
            return Ok(());
        }
        if matches!(
            self.purpose,
            ScopePurpose::RestoreAdmin | ScopePurpose::RestoreStage
        ) {
            // SEAM-03 INV-MD-02: (S4.18 T4-3e, V7) a restore scope's one range read: its own namespace's namespace-scope
            // QuotaReservation 0x60 rows, `header ‖ 0x60 ‖ 0x03 ‖ own namespace`, the prefix built by the gate from the
            // verified scope, and a non-empty range; never a bucket-scope reservation or any other family
            let own = self
                .header
                .get(self.header.len().saturating_sub(16)..)
                .filter(|n| n.len() == 16)
                .ok_or_else(violation)?;
            let mut prefix = self.header.clone();
            prefix.push(FAMILY_QUOTA_RESERVATION);
            prefix.push(QUOTA_SCOPE_NAMESPACE);
            prefix.extend_from_slice(own);
            let end = crate::key::strinc(&prefix)?;
            if R::DOMAIN != DomainClass::Namespace
                || R::FAMILY != FAMILY_QUOTA_RESERVATION
                || !range.start.starts_with(prefix.as_slice())
                || range.end.as_slice() > end.as_slice()
                || range.start >= range.end
            {
                return Err(violation());
            }
            return Ok(());
        }
        let sealing = self.purpose == ScopePurpose::NamespaceAuditSeal;
        // (S4.2-B) a tenant target's LimitsAdmin T2 append reads the newest batch under the same bound
        // (S4.2-C) and the System grant's, under the System header
        // (S3.6 slice 1a) and the tenant create's, under the System header
        let t2_append = matches!(
            self.purpose,
            ScopePurpose::LimitsAdmin
                | ScopePurpose::SystemRoleBindingAdmin
                | ScopePurpose::TenantCreate
                | ScopePurpose::NamespaceCreate
        ) && R::DOMAIN == DomainClass::Administrative
            && R::FAMILY == FAMILY_ADMIN_AUDIT_BATCH;
        // (S4.19 T3 user grant) a tenant user target's LimitsAdmin T2 append too
        let own_t2 = match self.purpose {
            ScopePurpose::LimitsAdmin => self.limits_tenant || self.limits_user,
            ScopePurpose::TenantCreate => self.tenant_create,
            // (S3.6 slice 1b) and the namespace create's, under the System header
            ScopePurpose::NamespaceCreate => self.namespace_create,
            _ => self.system_grant,
        };
        if t2_append && !own_t2 {
            return Err(violation());
        }
        if self.purpose == ScopePurpose::SystemInventoryRead {
            // SEAM-03 INV-MD-02: (S4.19 T1 slice 5, purpose 44) the start inside the System header's TenantNameIndex
            // prefix `01 20 00 02` (the header built by the gate from the verified scope), the end at most strinc of
            // it, and a non-empty range; a scope of any other shape has no header and range-reads nothing
            if self.header.is_empty() || R::FAMILY != FAMILY_TENANT_NAME_INDEX {
                return Err(violation());
            }
            let mut prefix = self.header.clone();
            prefix.push(FAMILY_TENANT_NAME_INDEX);
            let end = crate::key::strinc(&prefix)?;
            if !range.start.starts_with(prefix.as_slice())
                || range.end.as_slice() > end.as_slice()
                || range.start >= range.end
            {
                return Err(violation());
            }
            return Ok(());
        }
        if self.purpose == ScopePurpose::TenantInventoryRead {
            // SEAM-03 INV-MD-02: (S4.19 T1 slice 3, nv-stx5's yes, 18 Nov, purpose 42, C2) the start inside the scope
            // tenant's own tenant-home `header ‖ 0x04` prefix (the header built by the gate from the verified scope),
            // the end at most strinc of it, and a non-empty range; a tenantless gate has no header and range-reads
            // nothing, so the system home and other tenants' homes are unreachable
            if self.header.is_empty() || R::FAMILY != FAMILY_PRINCIPAL {
                return Err(violation());
            }
            let mut prefix = self.header.clone();
            prefix.push(FAMILY_PRINCIPAL);
            let end = crate::key::strinc(&prefix)?;
            if !range.start.starts_with(prefix.as_slice())
                || range.end.as_slice() > end.as_slice()
                || range.start >= range.end
            {
                return Err(violation());
            }
            return Ok(());
        }
        // SEAM-03 INV-MD-02: every other purpose also passes `scan_of`'s per-purpose refusals (S4.2-B: a namespace
        // target's System 0x06 range read; S4.19 T3: a tenant target's 0x62 range read), so the store's typed scan,
        // which checks its range here, refuses what it refused through `scan_of`. (Merge: placed after the
        // InstallationAdmin, SystemInventoryRead and TenantInventoryRead range checks above, which return on their own
        // bounds; `scan_of` refuses those purposes outright, because it has no bounds to check.) The audit sealer is
        // the exception: `scan_of` refuses its UNCHECKED typed scan, while here its range is checked below (one
        // partition of 0x70 or of T1 0x90 under its own namespace header), as for its named reads (`outbox_after`,
        // `last_audit_batch`). nv-stx5's SEAM-03 yes of 19 November 2026: the exception names exactly
        // NamespaceAuditSeal, so no later purpose inherits it; a direct `scan_of` call still refuses the sealer
        match self.purpose {
            ScopePurpose::NamespaceAuditSeal => {}
            _ => self.scan_of::<R>()?,
        }
        if self.purpose == ScopePurpose::LimitsAdmin && !t2_append {
            // SEAM-03 INV-MD-02: (S4.19 T1 slice 2, nv-stx5's yes, 18 Nov, C5 (a), family-generic arm) both bounds inside
            // the scope namespace's own `header ‖ R::FAMILY` prefix, the header built by the gate from the verified scope,
            // and a non-empty range; any family the purpose may range-read (`admit` above), a sub-range included. A
            // tenant target names no namespace and range-reads nothing, except main's S4.2-B role check below
            let prefix = if self.limits_namespace {
                let mut p = self.header.clone();
                p.push(R::FAMILY);
                p
            } else if self.limits_tenant
                && R::DOMAIN == DomainClass::Administrative
                && R::FAMILY == FAMILY_ROLE_BINDING
            {
                // SEAM-03 INV-MD-02: (S4.2-B) a tenant target's one range read is its role check's System 0x06 rows,
                // both bounds under the System header the codec builds (`ScopedRange::bounds`), never a tenant's
                crate::key::KeyBuf::administrative(
                    crate::key::AdminScope::System,
                    FAMILY_ROLE_BINDING,
                )?
                .as_bytes()
                .to_vec()
            } else {
                return Err(violation());
            };
            let end = crate::key::strinc(&prefix)?;
            if !range.start.starts_with(prefix.as_slice())
                || range.end.as_slice() > end.as_slice()
                || range.start >= range.end
            {
                return Err(violation());
            }
            return Ok(());
        }
        if !is_admin_audit(self.purpose) && !sealing && !t2_append {
            return Ok(());
        }
        if self.header.is_empty() {
            return Err(violation());
        }
        let fam_len = self.header.len().saturating_add(1);
        // a partition: `u16(partition)` after the family byte; (B5-18 M1) a T1 batch's is `u8(stream) ‖ u16(partition)`
        let part_bytes = if sealing && R::FAMILY == FAMILY_AUDIT_BATCH {
            3
        } else {
            2
        };
        let part_len = fam_len.saturating_add(part_bytes);
        let within = |k: &[u8]| {
            k.starts_with(self.header.as_slice()) && k.get(self.header.len()) == Some(&R::FAMILY)
        };
        let Some(prefix) = range.start.get(..part_len) else {
            return Err(violation());
        };
        // SEAM-03 INV-MD-02: (B5-18 M1) the sealer reads batches of stream T1 only, of one existing outbox partition
        if sealing {
            let stream_ok =
                R::FAMILY != FAMILY_AUDIT_BATCH || prefix.get(fam_len) == Some(&STREAM_T1);
            let partition = prefix
                .get(part_len.saturating_sub(2)..part_len)
                .and_then(|b| <[u8; 2]>::try_from(b).ok())
                .map(u16::from_be_bytes);
            if !stream_ok || partition.is_none_or(|p| p >= OUTBOX_PARTITIONS) {
                return Err(violation());
            }
        }
        let Ok(limit) = crate::key::strinc(prefix) else {
            return Err(violation());
        };
        if !within(&range.start)
            || range.end.as_slice() > limit.as_slice()
            || range.end.as_slice() < prefix
            || range.start >= range.end
        {
            return Err(violation());
        }
        Ok(())
    }

    /// (S4.19 T3) Before a typed range read of `R` (`GuardedTxn::scan`) over the bounds the codec built, with its
    /// `limit`: under `BudgetGrantAdmin` the range must be exactly its tenant's BudgetGrant `0x0A` prefix (a resume
    /// start inside it) and `limit` at most [`crate::authority::MAX_BUDGET_GRANT_SCAN`] + 1; every other purpose is
    /// unchanged (its range is the codec's and its limit `check_scan_limit`'s). Every `GuardedTxn::scan` implementor
    /// calls it after [`Self::scan_of`] and [`crate::authority::ScopedRange::bounds`].
    ///
    /// # Errors
    /// `MD_SCOPE_VIOLATION` under `BudgetGrantAdmin` for another family, range or a limit above the cap.
    // SEAM-03 INV-MD-07: (S4.19 T3) the gate checks the range against its own pins, independent of the codec's bounds
    // SEAM-03 INV-MD-08: (S4.19 T3) the per-tenant cap is enforced here, where the limit is seen
    pub fn scan_bounded<R: Record>(&self, range: &KeyRange, limit: u32) -> Result<(), MdError> {
        match &self.budget {
            Some(b) => b.scan(R::FAMILY, range, limit),
            None => Ok(()),
        }
    }

    /// Before a write of `v` (`R`) at `key`. `expected` is the compare-and-set revision of `put_if_revision`
    /// (`Some(None)`: expected absent) and `None` for a plain `put`.
    ///
    /// # Errors
    /// `MD_SCOPE_VIOLATION` outside the purpose's set; under `FeedDelivery` and (B5-18 M1) `NamespaceAuditSeal`, a cursor
    /// write that is not this scope's own consumer's, not a compare-and-set at the revision this transaction read, or not
    /// forward of the value it read; under `NamespaceAuditSeal`, a batch write that is not insert-if-absent; under
    /// `BackupTicket`, a `0xB0` plain put or, for a row this transaction read, a write not at its revision.
    // SEAM-03 INV-MD-02: S6.25 (F) condition 2 (SEAM-14), the cursor moves forward only, by compare-and-set
    pub fn put<R: Record>(
        &mut self,
        key: &[u8],
        v: &R,
        expected: Option<Option<u64>>,
    ) -> Result<(), MdError> {
        self.refuse_export_write()?;
        // SEAM-03 INV-MD-02: (S4.10b2-1b; nv-stx's SEAM-03 ruling of 22 November 2026 (b)) the route's pre-KMS check
        // scope is read-only: no write of any family under it, the 0xC3 insert included
        if self.sdr_read_only {
            return Err(violation());
        }
        self.admit(R::DOMAIN, R::FAMILY, FamilyOp::Put)?;
        // SEAM-02 INV-DM-13: (S4.10a) a bucket's encryption profile is written once, by its CreateBucket, and never
        // updated: only that scope writes a 0xC1 row, and only insert-if-absent
        if R::DOMAIN == DomainClass::Namespace
            && R::FAMILY == FAMILY_BUCKET_ENCRYPTION_PROFILE
            && (!self.bucket_create || expected != Some(None))
        {
            return Err(violation());
        }
        self.principal_admin_fence(R::DOMAIN, R::FAMILY, None)?;
        // SEAM-03 INV-MD-16: (S3.6 MAJOR, tenancy) a create-user scope's one Principal 0x04 write is the insert-if-absent
        // of its grant's new principal, homed in its own tenant, with exactly the new local user's row, once; every
        // other 0x04 or 0x06 write under the purpose stays refused by the allow arm
        if self.inserts_user_principal(R::DOMAIN, R::FAMILY, key, v, expected) {
            if let Some(arm) = self.user_principal.as_deref_mut() {
                arm.inserted = true;
            }
        } else {
            self.principal_admin_allow(R::DOMAIN, R::FAMILY, None)?;
        }
        self.principal_admin_idem(
            R::DOMAIN,
            R::FAMILY,
            FamilyOp::Put,
            Some(key),
            expected == Some(None),
        )?;
        self.principal_admin_credential(
            R::DOMAIN,
            R::FAMILY,
            FamilyOp::Put,
            Some(key),
            expected == Some(None),
        )?;
        // SEAM-03 INV-MD-16: (S2.x-M2) an add-credential scope's one mirror write is the root backfill's exact row,
        // once
        if R::DOMAIN == DomainClass::Namespace
            && R::FAMILY == FAMILY_POLICY_STRIPE
            && let Some(arm) = self.credential_mirror.as_deref_mut()
        {
            if !backfills_root_mirror(arm, v) {
                return Err(violation());
            }
            arm.backfilled = true;
        }
        // SEAM-03 INV-MD-02: (S3.6 slice 4) a revoke scope's one 0x08 write is exactly its revoke of the row it read,
        // and (nv-stx's 14d A1) its one 0x45 write the R18 re-put of the row it read, unchanged
        let revoke = self.credential_revoke.is_some()
            && R::DOMAIN == DomainClass::Namespace
            && R::FAMILY == FAMILY_S3_CREDENTIAL;
        let reput = self.credential_revoke.is_some()
            && R::DOMAIN == DomainClass::Namespace
            && R::FAMILY == FAMILY_S3_CREDENTIAL_BY_ID;
        self.principal_admin_revoke(
            R::DOMAIN,
            R::FAMILY,
            FamilyOp::Put,
            Some(key),
            (revoke && self.revokes_credential(key, v, expected))
                || (reput && self.reputs_by_id(key, v, expected)),
        )?;
        if let Some(arm) = self.credential_revoke.as_deref_mut() {
            arm.written |= revoke;
            arm.by_id_written |= reput;
        }
        // SEAM-03 INV-MD-16: (S4.20 P1b-2a, nv-stx5's R1) a registration inserts its own consumer's absent rows only:
        // never a plain put, an overwrite or a cursor advance, so a stored cursor is never rewound or reset
        if self.purpose == ScopePurpose::OutboxConsumerRegister {
            if !self.registers(key, v, expected) {
                return Err(violation());
            }
            self.wrote = true;
            return Ok(());
        }
        if self.purpose == ScopePurpose::ProviderOwnedRecords
            && R::DOMAIN == DomainClass::Administrative
        {
            // SEAM-03 INV-MD-02: (S4.20 P1b-1, nv-stx5's B2, B3) one row of its own families, tenant and namespace
            self.owned_admin_key(R::FAMILY, key)?;
            // SEAM-03 INV-MD-16: (nv-stx5's B2) insert-if-absent or compare-and-set at a revision; a plain put never
            if expected.is_none() {
                return Err(violation());
            }
            // SEAM-03 INV-MD-16: (S4.20 P4a) a BillingDocument 0x1E row is a ROUTE's only, inserted only (append-only
            // per INV-BIL-10 of SEAM-25), and only a credit note (doc_kind 2) or a payment record (doc_kind 3), (S4.20
            // P4b2) an adjustment (doc_kind 1) or a reconciliation (doc_kind 4). (S4.20 P5a c3; XO ruling 24 Nov (0x009A
            // tick lend, ≤4)) A TICK scope (no actor) inserts only an intake-made reconciliation: doc_kind 4, insert-if-
            // absent, its key's namespace (`4 ‖ namespace_id ‖ reconciliation_id`) the scope's own; never another kind,
            // never a Replace or compare-and-set
            let route_doc = self.route_scope()
                && self.billing_doc_kind(key).is_some_and(|k| {
                    matches!(
                        k,
                        BILLING_DOC_ADJUSTMENT
                            | BILLING_DOC_CREDIT_NOTE
                            | BILLING_DOC_PAYMENT_RECORD
                            | BILLING_DOC_RECONCILIATION
                    )
                });
            if R::FAMILY == FAMILY_BILLING_DOCUMENT
                && !(expected == Some(None) && (route_doc || self.tick_reconciliation(key)))
            {
                return Err(violation());
            }
            // SEAM-03 INV-MD-16: (S4.20 P4b1) an InvoiceInputPage 0x1D row is a ROUTE's only and inserted only (written
            // once at finalization, SEAM-25 §3.24); the key is a whole own-tenant row (owned_admin_key above)
            if R::FAMILY == FAMILY_INVOICE_INPUT_PAGE
                && !(self.route_scope() && expected == Some(None))
            {
                return Err(violation());
            }
            // SEAM-03 INV-MD-16: (S4.20 P5a, nv-stx5's MED on #4107) an administrative UsageCorrection 0x1B row is
            // appended only (SEAM-25 INV-BIL-32): a ROUTE scope (a reconciliation accept's) and the tick alike insert it
            // if absent, and never compare-and-set or replace a stored one
            if R::FAMILY == FAMILY_USAGE_CORRECTION && expected != Some(None) {
                return Err(violation());
            }
            // SEAM-03 INV-MD-02: (S4.20 P5a c6, nv-stx5's M1 on #4138) a TICK scope (no actor) writes exactly the
            // BillingSystem 0x1F rows its commit moves, as its read is narrowed: its own namespace's correction sequence
            // counter and that namespace's correction index rows; never another tenant's or namespace's row, nor an
            // invoice or credit-note counter (those are ROUTE writes, whose rules are unchanged)
            if R::FAMILY == FAMILY_BILLING_SYSTEM
                && !self.route_scope()
                && !self.own_correction_row(key)
            {
                return Err(violation());
            }
            self.wrote = true;
            return Ok(());
        }
        // SEAM-03 INV-MD-02: (S4.20 P3) a ROUTE commit's own audit and idempotency rows: its actor's 0x0B inserted (never
        // overwritten), its T1 `audit.required` event on partition 0 inserted, partition 0's head moved by
        // compare-and-set at the revision read (INV-MD-31); a tick scope (no actor) writes none of them
        if self.purpose == ScopePurpose::ProviderOwnedRecords
            && R::DOMAIN == DomainClass::Namespace
            && R::FAMILY != FAMILY_OUTBOX_CONSUMER
        {
            self.route_audit_key(R::FAMILY, key, true)?;
            match R::FAMILY {
                FAMILY_IDEMPOTENCY if expected == Some(None) => {}
                // SEAM-03 INV-MD-31: (S4.20 P4a, nv-stx5's L1 on #4059) the T1 event and the head move as the
                // ProtectionAudit arm holds them: one event per transaction at the order the head read gives next, and
                // the head moved once, by exactly one, from the value this transaction read
                FAMILY_OUTBOX_EVENT | FAMILY_OUTBOX_PARTITION_HEAD => {
                    self.route_emit_write(key, v, expected)?;
                }
                _ => return Err(violation()),
            }
            self.wrote = true;
            return Ok(());
        }
        self.own_key(R::FAMILY, key)?;
        self.profile_key(R::FAMILY, key)?;
        // SEAM-03 INV-MD-02: (S4.18 T2-1b) the ticket's rows are written only for what this transaction expects (insert
        // if absent or compare-and-set, never a plain put); its idempotency record and outbox events are inserted;
        // (S4.18 T4-1b) a restore's rows under the same rule
        if ticketed(self.purpose) {
            self.ticket_key(R::FAMILY, key, true)?;
            let ok = match R::FAMILY {
                FAMILY_BACKUP_RECORD | FAMILY_OUTBOX_PARTITION_HEAD => expected.is_some(),
                // SEAM-03 INV-MD-02: (S4.18 T4-3e) a restore's reservation is inserted or moved by compare-and-set; the
                // namespace shard (the grant install's) is only ever moved by compare-and-set, never created here
                FAMILY_QUOTA_RESERVATION => expected.is_some(),
                FAMILY_USAGE_COUNTER_SHARD => matches!(expected, Some(Some(_))),
                _ => expected == Some(None),
            };
            if !ok {
                return Err(violation());
            }
            // SEAM-03 INV-MD-02: (owner ruling of 17 November 2026) a 0xB0 row this transaction read is written only
            // at the revision it read: an insert-if-absent of a row read present, or a compare-and-set at a stale
            // revision, is an overwrite without CAS and is refused here, before the store's own commit-time check
            if R::FAMILY == FAMILY_BACKUP_RECORD
                && let Some((_, seen)) = self.ticket_rows.iter().find(|(k, _)| k.as_slice() == key)
                && expected != Some(*seen)
            {
                return Err(violation());
            }
        }
        // SEAM-03 INV-MD-02: (S4.18 T5-2) an import's record, idempotency record and outbox events are inserted only
        // (never a plain put, an overwrite or a compare-and-set of a record); the partition head moves by
        // compare-and-set (INV-MD-31)
        if self.purpose == ScopePurpose::ImportAdmit {
            self.import_key(R::FAMILY, key, true)?;
            let ok = match R::FAMILY {
                FAMILY_OUTBOX_PARTITION_HEAD => expected.is_some(),
                _ => expected == Some(None),
            };
            if !ok {
                return Err(violation());
            }
        }
        self.meter_key(R::FAMILY, key)?;
        // SEAM-03 INV-MD-02: (S3.9 slice 5, nv-stx7's SEAM-14 condition 2 of 18 November 2026) OutboxEvent has no
        // producer field, so the producer is the purpose: only a job request's own scope (purpose 43) appends a
        // `job.requested` event, under every purpose, restricted or not; and it appends nothing but that event and its
        // T1 `audit.required` row
        if R::FAMILY == FAMILY_OUTBOX_EVENT {
            let class = outbox_type_of(v);
            let is = |c: EventClass| class.as_deref() == Some(event_type(c).as_str());
            let requested = is(EventClass::JobRequested);
            let ok = if self.purpose == ScopePurpose::JobRequestAdmin {
                requested || is(EventClass::AuditRequired)
            } else if self.purpose == ScopePurpose::JobRequestedMint {
                // (S3.9 slice 5b B2, nv-stx5's ruling (3)) the mint appends its audit row and nothing else
                is(EventClass::AuditRequired)
            } else {
                !requested
            };
            if !ok {
                return Err(violation());
            }
        }
        // SEAM-03 INV-MD-02: (S4.32 S6r PR C, XO ruling option 1) the protection audit's one event and its head move
        if self.purpose == ScopePurpose::ProtectionAudit {
            self.rows_lost_write(key, v, expected)?;
        }
        // SEAM-03 INV-MD-02: (S4.19 T3) a BudgetGrantAdmin write is insert-if-absent or a compare-and-set at the revision
        // this transaction read, per key (`budget`); never an unconditional put
        if let Some(b) = &self.budget {
            b.put(R::FAMILY, key, expected, budget_body(v).as_deref())?;
            self.wrote = true;
            return Ok(());
        }
        // SEAM-03 INV-MD-61: (S4.20 slice 1) the meter append inserts its events and its idempotency record, never
        // overwrites; the partition head moves only by compare-and-set at the revision read (INV-MD-31)
        if self.purpose == ScopePurpose::LbAdapter {
            let ok = if R::FAMILY == FAMILY_OUTBOX_PARTITION_HEAD {
                expected.is_some()
            } else {
                expected == Some(None)
            };
            if !ok {
                return Err(violation());
            }
            // (S4.21 task 5) the append's own meter row: the one write a retention-bound delete may stand beside
            if R::DOMAIN == DomainClass::Namespace
                && R::FAMILY == FAMILY_IDEMPOTENCY
                && idempotency_of(v).is_some_and(|r| self.own_meter_row(&r))
            {
                self.meter_inserted = Some(key.to_vec());
            }
        }
        // SEAM-03 INV-MD-02: (KMS 2e, nv-stx5 condition 5) a profile version, an idempotency record and an outbox event
        // are inserted, never overwritten; the partition head moves only by compare-and-set at the revision read
        // (INV-MD-31), never by a plain put
        // SEAM-03 INV-MD-02: (S1.18 issuer, nv-stx5's ruling Q3 (a) and (d)) a session and its index are inserted, never
        // overwritten: an existing 0x29 (another session under the same hash) or 0x28 refuses the commit
        if self.purpose == ScopePurpose::ClusterSessionIssue && expected != Some(None) {
            return Err(violation());
        }
        // SEAM-03 INV-MD-16: (S4.10 P2 (a), nv-stx7's condition (a1)) a login name is inserted, never overwritten (an
        // existing 0x05 refuses the commit, so two redeems racing for one name never both commit); a credential and a
        // reset are inserted or replaced by a compare-and-set, never by a plain put
        if self.purpose == ScopePurpose::CredentialReset {
            let ok = if R::FAMILY == FAMILY_PRINCIPAL_BY_LOGIN_NAME {
                expected == Some(None)
            } else {
                expected.is_some()
            };
            if !ok {
                return Err(violation());
            }
        }
        // SEAM-03 INV-MD-16: (S5.8 slice 2, nv-stx5's ruling (D)) a group is written only by compare-and-put: created
        // expected absent, replaced at the revision this transaction read; never a plain put
        if self.purpose == ScopePurpose::IngressGroupsWrite && expected.is_none() {
            return Err(violation());
        }
        // SEAM-03 INV-MD-16: (S85, nv-stx5's ruling) a state value is created expected absent or replaced by a
        // compare-and-set at the revision the call read; never a plain put (the version is the record revision)
        if self.purpose == ScopePurpose::BindingState && expected.is_none() {
            return Err(violation());
        }
        // SEAM-03 INV-MD-16: (S4.21 cluster logout, nv-stx5's conditions 1 and 2 and nv-stx7's condition 2 of 16
        // November 2026) a session is revoked only by a compare-and-set of exactly Active -> Revoked (Logout) from the
        // row this transaction read, every other field (field 24 `commit_id`, the issue's identity, included) unchanged:
        // an insert, a plain put, another state, another reason or any other change is refused
        if self.purpose == ScopePurpose::ClusterSessionRevoke
            && !self.revokes_session(key, v, expected)
        {
            return Err(violation());
        }
        // SEAM-03 INV-MD-12: (P9 9b-3, nv-stx5's ruling) the bootstrap scope inserts T1's tenant rows, never overwrites;
        // (S4.2-D) nor the system root's rows and its SystemRoot 0x2D record
        if self.purpose == ScopePurpose::ClusterBootstrap
            && matches!(
                R::FAMILY,
                FAMILY_TENANT_RECORD
                    | FAMILY_TENANT_NAME_INDEX
                    | FAMILY_PRINCIPAL
                    | FAMILY_PRODUCT_REALM
                    | FAMILY_PRINCIPAL_BY_LOGIN_NAME
                    | FAMILY_LOCAL_CREDENTIAL
                    | FAMILY_SYSTEM_ROOT
            )
            && expected != Some(None)
        {
            return Err(violation());
        }
        // SEAM-03 INV-MD-02: (S4.2-D) the system-root step reads the realm and never writes it: only the tenant-rows
        // scope writes the first ProductRealm 0x03
        if self.purpose == ScopePurpose::ClusterBootstrap
            && self.boot_tenant_header.is_none()
            && R::FAMILY == FAMILY_PRODUCT_REALM
        {
            return Err(violation());
        }
        // SEAM-03 INV-MD-02: (S2.7 task 3, nv-stx5's conditions 2 and 4) under BindingAdmin the same for the idempotency
        // record and the outbox; a binding row or head row is written as the binding protocol needs (R23)
        let binding_row =
            self.purpose == ScopePurpose::BindingAdmin && R::FAMILY == FAMILY_PLUGIN_BINDING;
        // SEAM-03 INV-MD-02: (CT-AUZ-34, claim at bind) a BindingAdmin 0x44 write is exactly a claim of the unclaimed
        // grant row this transaction read: nothing else of that row may change, and no other 0x44 write exists
        let grant_row = self.purpose == ScopePurpose::BindingAdmin
            && R::DOMAIN == DomainClass::Namespace
            && R::FAMILY == FAMILY_DESTINATION_GRANT;
        if grant_row && !self.claims(key, v, expected) {
            return Err(violation());
        }
        if (admin_mutator(self.purpose) || self.purpose == ScopePurpose::BindingAdmin)
            && !binding_row
            && !grant_row
        {
            let cas = if R::FAMILY == FAMILY_OUTBOX_PARTITION_HEAD {
                expected.is_some()
            } else {
                expected == Some(None)
            };
            if !cas {
                return Err(violation());
            }
        }
        // SEAM-03 INV-MD-02: (S2.7 task 3 slice 1, nv-stx5's ruling) an idempotency record is inserted only if absent,
        // never overwritten; an installation is inserted only if absent or (S2.7 task 3 lend, its enable and disable)
        // replaced by a compare-and-set at the revision this transaction read, never by a plain put
        if self.purpose == ScopePurpose::InstallationAdmin
            && match R::FAMILY {
                FAMILY_ADMIN_IDEMPOTENCY => expected != Some(None),
                FAMILY_TENANT_INSTALLATION => expected.is_none(),
                _ => false,
            }
        {
            return Err(violation());
        }
        // SEAM-03 INV-MD-02: (S1.18 (C), nv-stx5's condition 3) an audit event and a sealed batch are inserted only if
        // absent: an existing row is a refusal at commit, never an overwrite; the head (AdminAudit only) is a plain put
        // or a compare-and-set after its locking read
        if is_admin_audit(self.purpose)
            && matches!(
                R::FAMILY,
                FAMILY_ADMIN_AUDIT_EVENT | FAMILY_ADMIN_AUDIT_BATCH
            )
            && expected != Some(None)
        {
            return Err(violation());
        }
        // SEAM-03 INV-MD-02: (WP-D3-19 task 2) a limits scope writes its target's document only, by compare-and-set
        // (SEAM-21 INV-ADM-17: the write is checked against what this transaction read), never its parent's; its
        // idempotency record and outbox event are inserted, and the partition head moves only by compare-and-set
        if self.purpose == ScopePurpose::LimitsAdmin {
            let ok = match R::FAMILY {
                FAMILY_LIMITS_CONFIG => {
                    expected.is_some() && self.limits_target.as_deref() == Some(key)
                }
                FAMILY_OUTBOX_PARTITION_HEAD => expected.is_some(),
                // SEAM-03 INV-MD-02: (S4.2-B) the T2 head moves by compare-and-set after its locking read (a tenant
                // target only: `own_key` pinned the key); the event and the AdminIdempotency record are inserted
                FAMILY_ADMIN_AUDIT_HEAD => {
                    expected.is_some() && (self.limits_tenant || self.limits_user)
                }
                // SEAM-21 INV-ADM-03: (S4.19 T3) the accepted grant's install: its instance and its OWN namespace's
                // shards, inserted or moved by compare-and-set; a bucket shard (0x04) is never written here
                FAMILY_GRANT_INSTANCE => {
                    let ok = expected.is_some();
                    self.limits_installed |= ok && self.limits_ns;
                    ok
                }
                // SEAM-21 INV-ADM-17: (S4.19 T3 follow-up, SEAM-03 owner nv-stx5's condition 2) an outbox event is
                // inserted and is either the document write's T1 `audit.required` or, after this transaction wrote its
                // namespace's GrantInstance, the one `limits.changed` of its OWN namespace; any other class is refused
                FAMILY_OUTBOX_EVENT => expected == Some(None) && self.limits_event_ok(v),
                // (S4.19 T3 user grant) a user install writes its target user's 0x06 shards only, never the namespace's
                FAMILY_USAGE_COUNTER_SHARD => {
                    let tail = key
                        .get(self.header.len().saturating_add(1)..)
                        .unwrap_or_default();
                    expected.is_some()
                        && (self.own_namespace_shard(tail) || self.own_user_shard(tail))
                }
                _ => expected == Some(None),
            };
            if !ok {
                return Err(violation());
            }
        }
        // SEAM-03 INV-MD-02: (S4.2-C) the System grant inserts its binding, its first-grant marker, its AdminIdempotency
        // record and its T2 event, never overwriting any; the T2 head moves only by compare-and-set after its locking
        // read
        // SEAM-03 INV-MD-12: (S3.6 slice 1a) the tenant create likewise: its three tenant rows, its AdminIdempotency
        // record and its T2 event are inserted, never overwritten; the T2 head moves only by compare-and-set
        // SEAM-03 INV-MD-12: (S3.6 slice 1b) and the namespace create: its ownership, name index, fence, profile and
        // stripes, its AdminIdempotency record and its T2 event are inserted, never overwritten; the head by compare-and-set
        if matches!(
            self.purpose,
            ScopePurpose::SystemRoleBindingAdmin
                | ScopePurpose::TenantCreate
                | ScopePurpose::NamespaceCreate
        ) {
            let ok = match R::FAMILY {
                FAMILY_ADMIN_AUDIT_HEAD => expected.is_some(),
                _ => expected == Some(None),
            };
            if !ok {
                return Err(violation());
            }
        }
        // SEAM-03 INV-MD-02: (S4.7 slice 5, nv-stx5's ruling of 14 November 2026) a role binding is inserted if absent
        // or revoked by a compare-and-set of exactly Active -> Revoked at generation + 1 from the row this transaction
        // read; an overwrite, a Revoked -> Active and any other change are refused. The idempotency record and the
        // outbox event are inserted, the partition head moves by compare-and-set, the NsPolicy stripes are put
        if self.purpose == ScopePurpose::RoleBindingAdmin {
            let ok = match R::FAMILY {
                FAMILY_NAMESPACE_ROLE_BINDING => {
                    expected == Some(None) || self.revokes(key, v, expected)
                }
                FAMILY_OUTBOX_PARTITION_HEAD => expected.is_some(),
                FAMILY_POLICY_STRIPE => true,
                _ => expected == Some(None),
            };
            if !ok {
                return Err(violation());
            }
        }
        // SEAM-03 INV-MD-02: (S4.19 T3, nv-stx5's C1 and C6) a transfer rewrites its bucket's 0x03 and 0x02 by
        // compare-and-set from the rows this transaction read, changing only the owner (and the record's policy
        // generation by one); it puts its bucket's stripes (never its target's mirror: pinned by `profile_key`, refused
        // here), inserts its idempotency record and outbox event, and moves the partition head by compare-and-set
        if let Some(o) = &self.ownership {
            let ok = match R::FAMILY {
                FAMILY_BUCKET_RECORD | FAMILY_BUCKET_NAME_CATALOG => {
                    self.moves_owner(o, key, v, expected)
                }
                FAMILY_POLICY_STRIPE => key != o.mirror.as_slice(),
                FAMILY_OUTBOX_PARTITION_HEAD => expected.is_some(),
                _ => expected == Some(None),
            };
            if !ok {
                return Err(violation());
            }
        }
        // SEAM-03 INV-MD-02: (S4.3 slices (a)+(b), purpose 48) the step's idempotency record is inserted in progress by
        // the admit and moved to its answer by the finish's compare-and-set at the revision read, never by a plain put;
        // the audit event is inserted and the partition head moves only by compare-and-set
        if self.purpose == ScopePurpose::KeyRewrapAdmin {
            let ok = match R::FAMILY {
                FAMILY_IDEMPOTENCY | FAMILY_OUTBOX_PARTITION_HEAD => expected.is_some(),
                _ => expected == Some(None),
            };
            if !ok {
                return Err(violation());
            }
        }
        // SEAM-03 INV-MD-02: (S4.10b2-1, nv-stx's condition 6; nv-stx3's SEAM-18 ruling Q6) the outbox is widened for the
        // 0xC3 record's own T1 audit row only: an event or head move is admitted only after this transaction inserted
        // a 0xC3 row (`admin_mutator` already narrowed the insert to expected-absent and the head to compare-and-set)
        if self.purpose == ScopePurpose::SecurityDomainRegistrationAdmin {
            if R::FAMILY == FAMILY_SECURITY_DOMAIN_REGISTRATION {
                self.sdr_inserted = true;
            } else if !self.sdr_inserted {
                return Err(violation());
            }
        }
        // SEAM-03 INV-MD-02: (q143 PR 3) a bucket record is rewritten only by a compare-and-set at the revision this
        // transaction read, never inserted or plainly overwritten; the idempotency record and the outbox event are
        // inserted, the partition head moves by compare-and-set, the bucket stripes are put
        if self.purpose == ScopePurpose::BucketIntegrityAdmin {
            let ok = match R::FAMILY {
                FAMILY_BUCKET_RECORD => matches!(expected, Some(Some(_))),
                FAMILY_OUTBOX_PARTITION_HEAD => expected.is_some(),
                FAMILY_POLICY_STRIPE => true,
                _ => expected == Some(None),
            };
            if !ok {
                return Err(violation());
            }
        }
        // SEAM-03 INV-MD-02: (B5-18 M1, nv-stx5's condition on 0x90) a sealed batch is inserted only if absent: an
        // existing row is a refusal at commit, never an overwrite (a plain put or a compare-and-set on a revision)
        if self.purpose == ScopePurpose::NamespaceAuditSeal
            && R::FAMILY == FAMILY_AUDIT_BATCH
            && expected != Some(None)
        {
            return Err(violation());
        }
        // SEAM-03 INV-MD-16: (B5-18 M1) the audit-sealer cursor moves as FeedDelivery's does, below: its own consumer's
        // row only, by compare-and-set at the revision this transaction read, forward only; never a plain put
        // SEAM-03 INV-MD-02: (S3.7 task 4a) a delivery's job and audit writes (`feed_write`)
        if self.purpose == ScopePurpose::FeedDelivery {
            self.feed_write(key, v, expected)?;
        }
        if !self.moves_own_cursor() || R::FAMILY != FAMILY_OUTBOX_CONSUMER {
            self.wrote = true;
            return Ok(());
        }
        if !self.own_cursor(key) {
            return Err(violation());
        }
        let Some(expected) = expected else {
            return Err(violation());
        };
        let Some((_, seen)) = self.cursors.iter().find(|(k, _)| k.as_slice() == key) else {
            return Err(violation());
        };
        let (base, revision) = match seen {
            Some((acked, rev)) => (*acked, Some(*rev)),
            None => (0, None),
        };
        let next = cursor_of(v).map(|c| c.acked_order);
        if revision != expected || next.is_none_or(|n| n <= base) {
            return Err(violation());
        }
        self.wrote = true;
        Ok(())
    }

    /// Under `RoleBindingAdmin`: whether writing `v` at `key` with compare-and-set `expected` is exactly a revoke of
    /// the row this transaction read there: that row `Active` at revision `r`, `expected` `Some(Some(r))`, and `v` the
    /// same row with state `Revoked` and `generation + 1`.
    fn revokes<R: Record>(&self, key: &[u8], v: &R, expected: Option<Option<u64>>) -> bool {
        let Some((_, Some((old, revision)))) =
            self.bindings.iter().find(|(k, _)| k.as_slice() == key)
        else {
            return false;
        };
        let (Some(new), Some(next)) = (binding_of(v), old.generation.checked_add(1)) else {
            return false;
        };
        let mut want = old.clone();
        want.state = RoleBindingState::Revoked as i32;
        want.generation = next;
        old.state == RoleBindingState::Active as i32
            && expected == Some(Some(*revision))
            && new == want
    }

    /// Under `BindingAdmin` (CT-AUZ-34, the SEAM-16 owner's claim-at-bind ruling): whether writing `v` at `key` with
    /// compare-and-set `expected` is exactly a claim of the DestinationGrant `0x44` row this transaction read there: that
    /// row `Active` and naming no binding at revision `r`, `expected` `Some(Some(r))`, and `v` the same row naming one
    /// non-zero 16-byte binding at binding generation 1, with `generation + 1`. First claim wins: a claimed row is never
    /// claimed again, and an insert, a revoke or any other change is refused.
    fn claims<R: Record>(&self, key: &[u8], v: &R, expected: Option<Option<u64>>) -> bool {
        use crate::records::destination_grant::GrantState;
        let Some((_, Some((old, revision)))) =
            self.grant_rows.iter().find(|(k, _)| k.as_slice() == key)
        else {
            return false;
        };
        let (Some(new), Some(next)) = (grant_of(v), old.generation.checked_add(1)) else {
            return false;
        };
        let named = new.binding_id.len() == 16 && new.binding_id.iter().any(|b| *b != 0);
        let mut want = old.clone();
        want.binding_id.clone_from(&new.binding_id);
        want.binding_generation = 1;
        want.generation = next;
        old.grant_state() == Some(GrantState::Active)
            && old.binding_id.is_empty()
            && old.binding_generation == 0
            && named
            && expected == Some(Some(*revision))
            && new == want
    }

    /// Under `BucketOwnershipAdmin` (S4.19 T3): whether writing `v` at `key` with compare-and-set `expected` is exactly
    /// an owner move of the `0x03` or `0x02` row this transaction read there: that row naming the scope's bucket at
    /// revision `r` (a record `Active`, at the scope's own record key), `expected` `Some(Some(r))`, and `v` the same row
    /// with `owner_principal` the scope's target and, for the record, `bucket_policy_generation + 1`; nothing else
    /// changed. An insert, a delete or any other change is refused.
    fn moves_owner<R: Record>(
        &self,
        o: &OwnershipKeys,
        key: &[u8],
        v: &R,
        expected: Option<Option<u64>>,
    ) -> bool {
        let Some((_, Some((old, revision)))) = o.rows.iter().find(|(k, _)| k.as_slice() == key)
        else {
            return false;
        };
        if expected != Some(Some(*revision)) {
            return false;
        }
        let mut new = Vec::new();
        if v.encode_body(&mut new).is_err() {
            return false;
        }
        match R::FAMILY {
            FAMILY_BUCKET_RECORD => {
                let (Some(old), Some(new)) =
                    (decoded::<BucketRecord>(old), decoded::<BucketRecord>(&new))
                else {
                    return false;
                };
                let Some(next) = old.bucket_policy_generation.checked_add(1) else {
                    return false;
                };
                let mut want = old.clone();
                want.owner_principal = o.target.to_vec();
                want.bucket_policy_generation = next;
                key == o.record.as_slice()
                    && old.bucket_id.as_slice() == o.bucket.as_slice()
                    && old.state == BucketState::Active as i32
                    && new == want
            }
            FAMILY_BUCKET_NAME_CATALOG => {
                let (Some(old), Some(new)) = (
                    decoded::<BucketNameEntry>(old),
                    decoded::<BucketNameEntry>(&new),
                ) else {
                    return false;
                };
                let mut want = old.clone();
                want.owner_principal = o.target.to_vec();
                old.bucket_id.as_slice() == o.bucket.as_slice() && new == want
            }
            _ => false,
        }
    }

    /// Under `ClusterSessionRevoke`: whether writing `v` at `key` with compare-and-set `expected` is exactly a logout of
    /// the `0x28` row this transaction read there: that row Active (reason 0) at revision `r`, `expected`
    /// `Some(Some(r))`, and `v` the same row with state Revoked and reason Logout (1), nothing else changed.
    fn revokes_session<R: Record>(&self, key: &[u8], v: &R, expected: Option<Option<u64>>) -> bool {
        let Some((_, Some((old, revision)))) =
            self.sessions.iter().find(|(k, _)| k.as_slice() == key)
        else {
            return false;
        };
        let Some(new) = session_of(v) else {
            return false;
        };
        let mut want = old.clone();
        want.state = STATE_REVOKED;
        want.revoke_reason = REVOKE_LOGOUT;
        old.state == STATE_ACTIVE
            && old.revoke_reason == 0
            && expected == Some(Some(*revision))
            && new == want
    }

    /// (S3.6 slice 4; SEAM-03 owner nv-stx's rulings 14a Q2 (b) and Q3) Under a revoke-credential scope: whether
    /// writing `v` at `key` with compare-and-set `expected` is exactly the revoke of the `0x08` row this transaction
    /// read there (the one the grant's `0x45` named): that row not `Revoked` at revision `r`, `expected`
    /// `Some(Some(r))`, and `v` the same row with state `Revoked` and `credential_generation` + 1, nothing else changed
    /// (`Revoked` is terminal: it never moves, and nothing else is rewritten).
    fn revokes_credential<R: Record>(
        &self,
        key: &[u8],
        v: &R,
        expected: Option<Option<u64>>,
    ) -> bool {
        let Some(arm) = self.credential_revoke.as_deref() else {
            return false;
        };
        let (Some(at), Some((old, revision))) = (arm.credential.as_ref(), arm.seen.as_ref()) else {
            return false;
        };
        let (Some(new), Some(next)) = (credential_of(v), old.credential_generation.checked_add(1))
        else {
            return false;
        };
        let mut want = old.clone();
        want.state = CredentialState::Revoked as i32;
        want.credential_generation = next;
        at.as_slice() == key
            && old.state != CredentialState::Revoked as i32
            && expected == Some(Some(*revision))
            && new == want
    }

    /// (S3.6 slice 4; SEAM-03 owner nv-stx's ruling 14d A1 of 20 November 2026, SEAM-03 §3.6.11 R18) Under a
    /// revoke-credential scope: whether writing `v` at `key` with compare-and-set `expected` is exactly the R18-coupled
    /// re-put of the grant credential's `0x45` row this transaction read: `key` that row's, `expected` `Some(Some(r))` at
    /// the revision read, and `v`'s body byte for byte the body read (the access key ID unchanged). Only the header
    /// fields the codec moves on a write (revision, generation) may differ; any other byte difference is refused.
    fn reputs_by_id<R: Record>(&self, key: &[u8], v: &R, expected: Option<Option<u64>>) -> bool {
        let Some(arm) = self.credential_revoke.as_deref() else {
            return false;
        };
        let Some((old, revision)) = arm.by_id_seen.as_ref() else {
            return false;
        };
        let (mut new_body, mut old_body) = (Vec::new(), Vec::new());
        if R::DOMAIN != DomainClass::Namespace
            || R::FAMILY != FAMILY_S3_CREDENTIAL_BY_ID
            || v.encode_body(&mut new_body).is_err()
            || old.encode_body(&mut old_body).is_err()
        {
            return false;
        }
        arm.by_id.as_slice() == key && expected == Some(Some(*revision)) && new_body == old_body
    }

    /// Before a delete of `R` at `key`.
    ///
    /// # Errors
    /// `MD_SCOPE_VIOLATION` outside the purpose's set; under `LbAdapter`, any delete but the retention bound's guarded
    /// one ([`Self::meter_prunes`]).
    pub fn delete<R: Record>(&mut self, key: &[u8]) -> Result<(), MdError> {
        self.refuse_export_write()?;
        self.admit(R::DOMAIN, R::FAMILY, FamilyOp::Delete)?;
        self.principal_admin_fence(R::DOMAIN, R::FAMILY, None)?;
        self.principal_admin_allow(R::DOMAIN, R::FAMILY, None)?;
        self.principal_admin_idem(R::DOMAIN, R::FAMILY, FamilyOp::Delete, Some(key), false)?;
        self.principal_admin_credential(R::DOMAIN, R::FAMILY, FamilyOp::Delete, Some(key), false)?;
        self.principal_admin_revoke(R::DOMAIN, R::FAMILY, FamilyOp::Delete, Some(key), false)?;
        self.own_key(R::FAMILY, key)?;
        self.profile_key(R::FAMILY, key)?;
        // SEAM-03 INV-MD-61: (S4.21 task 5, nv-stx's conditions (b), (c)) the meter scope deletes only one own meter
        // 0x0B row, read in this transaction, beside its own append's insert
        if self.purpose == ScopePurpose::LbAdapter && !self.meter_prunes(R::FAMILY, key) {
            return Err(violation());
        }
        self.wrote = true;
        Ok(())
    }

    /// (S4.18 T4-3a; ruling Q2, nv-stx2's SEAM-03 conditions) Before a raw staged write of `key`: an insert of verbatim
    /// value bytes when `put`, else a delete. Only a `RestoreStage` scope, and only a key strictly under its own restore's
    /// `0x31` header (`01 31 tenant namespace restore ‖ family ‖ tuple`).
    ///
    /// # Errors
    /// `MD_SCOPE_VIOLATION` for every other purpose, another restore's or namespace's header, another domain, or a key
    /// that does not decode.
    // SEAM-03 INV-MD-02: the 0x31 domain is reachable only by its own restore's staging scope
    pub fn staged_write(&mut self, key: &[u8], put: bool) -> Result<(), MdError> {
        self.refuse_export_write()?;
        let header = self.stage_header()?;
        let (h, _) = read_header(key).map_err(|_| violation())?;
        if h.domain != DomainClass::NamespaceStaging
            || key.len() <= header.len()
            || !key.starts_with(header)
        {
            return Err(violation());
        }
        let op = if put { FamilyOp::Put } else { FamilyOp::Delete };
        self.admit(DomainClass::NamespaceStaging, h.family, op)?;
        self.wrote = true;
        Ok(())
    }

    /// (S4.18 T4-3a) The one range a `RestoreStage` scope may read of the `0x31` domain: its own restore's header,
    /// `[header, strinc(header))`, built here from the verified scope (SEAM-03 INV-MD-07), never by the caller.
    ///
    /// # Errors
    /// `MD_SCOPE_VIOLATION` for every other purpose.
    pub fn staged_range(&self) -> Result<KeyRange, MdError> {
        let header = self.stage_header()?;
        self.live()?;
        Ok(KeyRange {
            start: header.to_vec(),
            end: crate::key::strinc(header).map_err(|_| violation())?,
        })
    }

    /// (S4.18 T4-3b) [`Self::staged_range`] from just after `after`, a key of the scope's own restore (the last key
    /// of a previous page), so a verification pages through its own rows only.
    ///
    /// # Errors
    /// `MD_SCOPE_VIOLATION` for every other purpose, and for an `after` outside the scope's own restore header.
    pub fn staged_range_from(&self, after: &[u8]) -> Result<KeyRange, MdError> {
        let range = self.staged_range()?;
        // SEAM-03 INV-MD-07: a resume key is the scope's own staged key, never a caller's way into another range
        if after.len() <= range.start.len() || !after.starts_with(&range.start) {
            return Err(violation());
        }
        let mut start = after.to_vec();
        start.push(0);
        Ok(KeyRange {
            start,
            end: range.end,
        })
    }

    /// A `RestoreStage` scope's `0x31` header; refused for every other purpose.
    fn stage_header(&self) -> Result<&[u8], MdError> {
        match self.stage.as_deref() {
            Some(p) if self.purpose == ScopePurpose::RestoreStage => Ok(&p.header),
            _ => Err(violation()),
        }
    }

    /// Whether `r` is a meter checkpoint row of this `LbAdapter` scope's own producer.
    fn own_meter_row(&self, r: &IdempotencyRecord) -> bool {
        self.meter_producer
            .is_some_and(|p| r.actor_id.as_slice() == p.as_slice())
            && r.operation == METER_CHECKPOINT_OPERATION
    }

    /// Under `LbAdapter` (S4.21 task 5): whether a delete of `family` at `key` (already checked to be this scope's
    /// namespace) is the retention bound's guarded point delete: an Idempotency `0x0B` key of the scope's own producer
    /// ([`Self::meter_key`]) that this transaction point-read, whose stored body names that producer and
    /// `METER_CHECKPOINT_OPERATION`, in a transaction that already inserted another own meter row. A prefix or other
    /// unread key, an absent row, another actor's or operation's row and the row just inserted are all refused.
    fn meter_prunes(&self, family: u8, key: &[u8]) -> bool {
        family == FAMILY_IDEMPOTENCY
            && self.meter_key(family, key).is_ok()
            && self.meter_inserted.as_deref().is_some_and(|k| k != key)
            && self
                .meter_rows
                .iter()
                .find(|(k, _)| k.as_slice() == key)
                .and_then(|(_, seen)| seen.as_ref())
                .is_some_and(|r| self.own_meter_row(r))
    }

    /// Before an operation that names no family the gate can check (`lock_ahead`, `guard`, a fenced read).
    ///
    /// # Errors
    /// `MD_SCOPE_VIOLATION` under either grant purpose.
    pub fn unchecked(&self) -> Result<(), MdError> {
        // SEAM-03 INV-MD-02: (S4.18 T5-1b, nv-stx's C2) an export-read scope takes no lock and joins no guard
        self.refuse_export_write()?;
        // SEAM-03 INV-MD-02: (S3.6 slice 3) an add-credential scope names every key it reaches; an untyped one is refused
        // (S3.6 slice 4) so does a revoke scope
        if self.restricted() || self.credential_mirror.is_some() || self.credential_revoke.is_some()
        {
            return Err(violation());
        }
        Ok(())
    }

    /// Before `commit` writes `m`, the transaction's own PublicationMarker (`0x16`, SEAM-20 INV-ERR-13).
    ///
    /// # Errors
    /// `MD_SCOPE_VIOLATION` under `OutboxScan`, which writes nothing; under `FeedDelivery`, an object-grouped marker or
    /// a commit that wrote no admitted row (no standalone marker write).
    // SEAM-03 INV-MD-02: S6.25 (F) ruling 2 Q3(a) (SEAM-14), 0x16 is write-only, the commit's own marker beside a write
    pub fn marker(&self, m: &MarkerPut) -> Result<(), MdError> {
        // SEAM-03 INV-MD-02: (S4.18 T5-1b, nv-stx's C2) an export-read scope commits nothing, so writes no marker
        self.refuse_export_write()?;
        // SEAM-03 INV-MD-02: (S3.6 slice 4) a revoke scope's commit is self-marked (its CommitId is in the 0x0B record):
        // it writes no marker row
        if self.credential_revoke.is_some() {
            return Err(violation());
        }
        match self.purpose {
            // (P9 9b-1) the bootstrap scope's commit is self-marked: it never writes a marker row; a metering
            // reconciliation (S4.2 task 8a) is read-only
            ScopePurpose::OutboxScan
            | ScopePurpose::ClusterBootstrap
            | ScopePurpose::MeteringReconcile
            | ScopePurpose::NamespaceProfileAdmin
            | ScopePurpose::ClusterSessionRead
            | ScopePurpose::BindingAdmin
            // (S85) self-marked by its per-call CommitId, as BindingAdmin
            | ScopePurpose::BindingState
            // (S1.18 issuer) the lookup writes nothing; the issue's commit is self-marked (its scope's CommitId), as the
            // bootstrap latch's: a standalone 0x16 needs a namespace header the administrative system scope lacks
            | ScopePurpose::ClusterAccountLookup
            | ScopePurpose::ClusterSessionIssue
            // (S4.21 cluster logout) self-marked as the issue is
            | ScopePurpose::ClusterSessionRevoke
            // (S4.10 P2 (a)) self-marked: the 0x27 row records its issue's and its redeem's CommitId
            | ScopePurpose::CredentialReset
            | ScopePurpose::RoleBindingAdmin
            // (S4.19 T3) self-marked as a role binding write is
            | ScopePurpose::BucketOwnershipAdmin
            | ScopePurpose::BackupPolicyAdmin
            // (S3.9 slice 5) a job request's commit is self-marked (its request's CommitId)
            | ScopePurpose::JobRequestAdmin
            // (S3.9 slice 5b B2) a mint's commit is self-marked (its own CommitId)
            | ScopePurpose::JobRequestedMint
            // (S4.3) the key-rewrap step's admit and finish are self-marked as the profile update is
            | ScopePurpose::KeyRewrapAdmin
            // (S4.18 T2-1b) the ticket and acceptance commits are self-marked
            | ScopePurpose::BackupTicket
            // (S4.18 T4-1b) as the restore create and abort are
            | ScopePurpose::RestoreAdmin
            // (S4.18 T5-2) the import admit's commit is self-marked
            | ScopePurpose::ImportAdmit
            | ScopePurpose::LimitsAdmin
            // (S4.19 T3) self-marked: the infrastructure domain has no marker row
            | ScopePurpose::BudgetGrantAdmin
            | ScopePurpose::NamespaceAuthzRead
            // (S4.3 PR-C C1) the retirement census is read-only
            | ScopePurpose::RetireCensus
            // (S4.32 S6r) and so is the protection census
            | ScopePurpose::ProtectionCensus
            // (S4.32 S6r PR C) the protection audit's commit is self-marked (its scope's CommitId): no 0x16 row
            | ScopePurpose::ProtectionAudit
            // (S1.18 (C)) both audit scopes are self-marked: an Administrative scope has no marker row
            | ScopePurpose::AdminAudit
            | ScopePurpose::AdminAuditSeal
            // (S2.7 task 3 slice 1) self-marked by its CommitId, as BindingAdmin
            | ScopePurpose::InstallationAdmin
            // (S4.20 slice 1) the meter append is self-marked: its idempotency record names the scope's CommitId
            | ScopePurpose::LbAdapter
            // (S5.8 slice 1) both read scopes write nothing
            | ScopePurpose::RoleBindingRead
            | ScopePurpose::IngressGroups
            // (S4.20 P1b-1) a provider's commit is self-marked by its scope's CommitId; (P1b-2a) so is a registration
            | ScopePurpose::ProviderOwnedRecords
            | ScopePurpose::OutboxConsumerRegister
            // (S4.20 P1b-3a, nv-stx5's C6) a provider's read writes nothing
            | ScopePurpose::ProviderOwnedRead
            // SEAM-03 INV-MD-02: (S4.19 T1 slice 3, nv-stx5's yes, 18 Nov, purpose 42, C1) the inventory read writes
            // nothing, its marker included
            | ScopePurpose::TenantInventoryRead
            // SEAM-03 INV-MD-02: (S4.19 T1 slice 5, purpose 44) the system inventory read writes nothing, its marker
            // included
            | ScopePurpose::SystemInventoryRead
            // (S5.8 slice 2) the write's commit is self-marked (the dispatch's CommitId)
            | ScopePurpose::IngressGroupsWrite
            // (S3.6 slice 1a) the tenant create's commit is self-marked (its AdminIdempotency record names the CommitId)
            | ScopePurpose::TenantCreate
            // SEAM-03 INV-MD-02: (B5-18 M1) the namespace audit sealer is self-marked: its commit carries its scope's
            // CommitId and writes no 0x16 row, so no bucket is named
            | ScopePurpose::NamespaceAuditSeal
            // (SEAM-06 §3.15.5) the TimePolicy change writes nothing through the gate
            | ScopePurpose::TimePolicyWrite
            // (S6.23 MAJOR-B) the marker write is self-marked: an upsert, re-run after a crash
            | ScopePurpose::HeldKeyMarker
            // (S3.6 slice 1b) and the namespace create's likewise
            | ScopePurpose::NamespaceCreate
            // (S4.10b2-1) the registration record's commit is self-marked (its scope's CommitId)
            | ScopePurpose::SecurityDomainRegistrationAdmin => Err(violation()),
            ScopePurpose::FeedDelivery
                if !self.wrote || !matches!(m.key(), PublicationMarkerKey::Standalone { .. }) =>
            {
                Err(violation())
            }
            // SEAM-03 INV-MD-02: (S3.7 task 4a; SEAM-14 condition 3) checked at commit, whatever the write order: an
            // audit event or a head move commits only with the terminal move of the very job the event names
            ScopePurpose::FeedDelivery if !self.feed_audit_paired() => Err(violation()),
            _ => Ok(()),
        }
    }

    /// Once at commit, before anything is applied, whatever the scope and whether or not a marker is written (a
    /// self-marked commit never calls [`Self::marker`]).
    ///
    /// # Errors
    /// `MD_SCOPE_VIOLATION` under `ProtectionAudit` unless the transaction both inserted its one event and moved partition
    /// 0's head. Every other purpose: `Ok`.
    // SEAM-03 INV-MD-02: (S4.32 S6r PR C, nv-stx-6e's L1, the FeedDelivery pairing's precedent) the protection audit's
    // event and its head move land together or not at all; the purpose exists only to write them, so both
    pub fn at_commit(&self) -> Result<(), MdError> {
        if self.purpose == ScopePurpose::ProtectionAudit
            && !self.rows_lost.as_deref().is_some_and(|w| w.event && w.head)
        {
            return Err(violation());
        }
        // SEAM-03 INV-MD-31: (S4.20 P4a, nv-stx5's L1 on #4059) a ROUTE commit's T1 event and its head move land
        // together or not at all
        if self.route_scope() && self.rows_lost.as_deref().is_some_and(|w| w.event != w.head) {
            return Err(violation());
        }
        Ok(())
    }

    /// `ProtectionAudit`: the transaction's writes and head read, allocated on first use.
    fn rows_lost_mut(&mut self) -> &mut RowsLostWrites {
        self.rows_lost.get_or_insert_with(Box::default)
    }

    /// `FeedDelivery`: the transaction's outbox writes are none at all, or exactly one `ext.job.finished` event with
    /// partition 0's head moved, naming the job this transaction moved to a terminal state.
    fn feed_audit_paired(&self) -> bool {
        let Some(a) = self.feed_audit.as_deref() else {
            return true;
        };
        match &a.job_audited {
            None => !a.head_moved,
            Some(job) => a.head_moved && a.job_ended.as_ref() == Some(job),
        }
    }

    /// `FeedDelivery`: the transaction's job-step audit state, allocated on first use.
    fn feed_audit_mut(&mut self) -> &mut FeedAudit {
        self.feed_audit.get_or_insert_with(Box::default)
    }
}

/// Refuses a scope-level call no gate can follow (`resolve`, `read_snapshot`, every CP-019 path outside
/// `GuardedTxn`) under either grant purpose.
///
/// # Errors
/// `MD_SCOPE_VIOLATION` under `OutboxScan` or `FeedDelivery`.
pub fn refuse_grant_scope(scope: &MetadataScope) -> Result<(), MdError> {
    if restricts(scope.purpose()) {
        return Err(violation());
    }
    Ok(())
}

/// Under `IngressGroups` (S5.8 slice 1): `key` is exactly one IngressGroup `0x0B` row, `<infrastructure> 0B ‖
/// group_id`, with nothing after the tuple, so no key names a range or prefix.
// SEAM-03 INV-MD-02: (nv-stx5's ruling of 15 November 2026, item 3) exact gets only
fn exact_ingress_group_key(key: &[u8]) -> bool {
    let Ok((h, mut r)) = read_header(key) else {
        return false;
    };
    h.domain == DomainClass::Infrastructure
        && h.family == FAMILY_INGRESS_GROUP
        && h.record_family == FAMILY_INGRESS_GROUP
        && r.id().is_ok()
        && r.finish().is_ok()
}

/// Under `RoleBindingRead` (S5.8 slice 1): `key` is exactly one System administrative RoleBinding `0x06` row, `01 20
/// 00 06 ‖ binding_id`, with nothing after the tuple; a tenant's `0x06` key is not one.
// SEAM-03 INV-MD-02: (nv-stx5's ruling of 15 November 2026, item 4 (b)) the System scope's rows only
fn exact_system_binding_key(key: &[u8]) -> bool {
    let Ok((h, mut r)) = read_header(key) else {
        return false;
    };
    h.domain == DomainClass::Administrative
        && h.admin_scope == Some(AdminScope::System)
        && h.family == FAMILY_ROLE_BINDING
        && h.record_family == FAMILY_ROLE_BINDING
        && r.id().is_ok()
        && r.finish().is_ok()
}

/// Under `TenantCreate` (S3.6 slice 1a): `key` is one system TenantNameIndex `0x02` row, `01 20 00 02 ‖ esc(name)`; a
/// tenant header or another family is not one. The name is the `TenantName` type at the key's encoder, so a folded or
/// unchecked spelling never reaches a key.
// SEAM-03 INV-MD-02: the system scope's name rows only
fn system_name_index_key(key: &[u8]) -> bool {
    read_header(key).is_ok_and(|(h, _)| {
        h.domain == DomainClass::Administrative
            && h.admin_scope == Some(AdminScope::System)
            && h.family == FAMILY_TENANT_NAME_INDEX
            && h.record_family == FAMILY_TENANT_NAME_INDEX
    })
}

/// Under `NamespaceCreate` (S3.6 slice 1b): `key` is one NamespaceNameIndex `0x2E` row of `tenant`, `01 20 01 ‖ tenant
/// ‖ 2E ‖ esc(name)` with a name; the system header, another tenant's or another family is not one. The name is the
/// `NamespaceName` type at the key's encoder, so a folded or unchecked spelling never reaches a key.
// SEAM-03 INV-MD-02: the scope's own tenant's name rows only
fn tenant_name_row_key(key: &[u8], tenant: &[u8]) -> bool {
    let Ok(tenant) = <[u8; 16]>::try_from(tenant) else {
        return false;
    };
    read_header(key).is_ok_and(|(h, mut r)| {
        h.domain == DomainClass::Administrative
            && h.admin_scope == Some(AdminScope::Tenant(tenant))
            && h.family == FAMILY_NAMESPACE_NAME_INDEX
            && h.record_family == FAMILY_NAMESPACE_NAME_INDEX
            && r.esc().is_ok_and(|name| !name.is_empty())
            && r.finish().is_ok()
    })
}

/// Under `NamespaceCreate` (S2.x-M): `key` is one principal mirror row, `<namespace header> 05 03 ‖ principal ‖ 00 00`
/// (PolicyStripe `0x05`, `scope_kind` `0x03`, stripe 0), of exactly the namespace whose NamespaceFence key is `fence`
/// (the scope's new namespace, pinned at construction); another namespace's or tenant's mirror, another stripe, an
/// NsPolicy or bucket stripe, or trailing bytes are not one. Which principal is CP-019's to decide (the tenant root).
// SEAM-03 INV-MD-02: the new namespace's own mirror rows only; the gate narrows every write to insert-if-absent
fn new_namespace_mirror_key(key: &[u8], fence: &[u8]) -> bool {
    let (Ok((f, _)), Ok((h, mut r))) = (read_header(fence), read_header(key)) else {
        return false;
    };
    f.domain == DomainClass::Namespace
        && f.family == FAMILY_NAMESPACE_FENCE
        && h.domain == DomainClass::Namespace
        && h.tenant == f.tenant
        && h.namespace == f.namespace
        && h.family == FAMILY_POLICY_STRIPE
        && h.record_family == FAMILY_POLICY_STRIPE
        && r.byte()
            .is_ok_and(|k| k == crate::authority::STRIPE_SCOPE_PRINCIPAL)
        && r.id().is_ok()
        && r.u16().is_ok_and(|s| s == 0)
        && r.finish().is_ok()
}

/// Under `ClusterSessionRead`: `key` is exactly one row of `family` (module doc). A `0x29` key is the system scope's
/// with credential kind 1 and one SHA-256 digest; a `0x28` key the system scope's with one session ID; a `0x04` key
/// any administrative scope's with one principal ID. Nothing may follow the tuple, so no key names a range or prefix.
/// Which `0x04` home is read, and that it follows the `0x28` row, is CP-019's resolve's to enforce (it takes the home
/// only from that row), not this per-key check's.
// SEAM-03 INV-MD-02: (nv-stx5's ruling, condition 4) exact gets only; a forged or widened key never reaches the store
fn exact_session_key(family: u8, key: &[u8]) -> bool {
    let Ok((h, mut r)) = read_header(key) else {
        return false;
    };
    if h.domain != DomainClass::Administrative || h.family != family || h.record_family != family {
        return false;
    }
    let system = h.admin_scope == Some(AdminScope::System);
    let tuple = match family {
        FAMILY_CREDENTIAL_HASH_INDEX => {
            system && r.byte().is_ok_and(|k| k == KIND_ACCESS_TOKEN) && r.digest_sha256().is_ok()
        }
        FAMILY_SESSION => system && r.id().is_ok(),
        FAMILY_PRINCIPAL => h.admin_scope.is_some() && r.id().is_ok(),
        _ => false,
    };
    tuple && r.finish().is_ok()
}

/// Under an Administrative audit purpose: `key` is exactly one row of `family` under `header` (the scope's own
/// Administrative header): an AuditEvent `0x20` `(partition, seq ≥ 1)`, an AuditHead `0x21` `(partition)` or an
/// AuditBatch `0x22` `(partition, batch_seq ≥ 1)`, with nothing after the tuple.
// SEAM-03 INV-MD-02: (S1.18 (C), nv-stx5's conditions 1-2) the header is proven to be the scope's before the tuple is
// parsed, so a tenant scope never names the system's rows or another tenant's, and the reverse
fn exact_admin_audit_key(header: &[u8], family: u8, key: &[u8]) -> bool {
    if header.is_empty() || !key.starts_with(header) || key.get(header.len()) != Some(&family) {
        return false;
    }
    let Ok((h, mut r)) = read_header(key) else {
        return false;
    };
    if h.domain != DomainClass::Administrative || h.family != family || h.record_family != family {
        return false;
    }
    let tuple = match family {
        FAMILY_ADMIN_AUDIT_EVENT | FAMILY_ADMIN_AUDIT_BATCH => {
            r.u16().is_ok() && r.u64().is_ok_and(|s| s != 0)
        }
        FAMILY_ADMIN_AUDIT_HEAD => r.u16().is_ok(),
        _ => false,
    };
    tuple && r.finish().is_ok()
}

/// Under `NamespaceAuditSeal` (B5-18 M1): `key` is exactly one AuditBatch `0x90` row of stream T1 under `header` (the
/// scope's own namespace header): `header ‖ 0x90 ‖ u8(T1) ‖ u16(partition < OUTBOX_PARTITIONS) ‖ u64(batch_seq ≥ 1)`,
/// with nothing after the tuple.
// SEAM-03 INV-MD-02: (nv-stx5's conditions) the header is proven to be the scope's before the tuple is parsed, so no other
// namespace's batch, no other stream's and no prefix is ever written
fn exact_t1_batch_key(header: &[u8], key: &[u8]) -> bool {
    if header.is_empty()
        || !key.starts_with(header)
        || key.get(header.len()) != Some(&FAMILY_AUDIT_BATCH)
    {
        return false;
    }
    let Ok((h, mut r)) = read_header(key) else {
        return false;
    };
    h.domain == DomainClass::Namespace
        && h.family == FAMILY_AUDIT_BATCH
        && h.record_family == FAMILY_AUDIT_BATCH
        && r.byte().is_ok_and(|s| s == STREAM_T1)
        && r.u16().is_ok_and(|p| p < OUTBOX_PARTITIONS)
        && r.u64().is_ok_and(|s| s != 0)
        && r.finish().is_ok()
}

/// Under `ClusterAccountLookup` and `ClusterSessionIssue` (S1.18 issuer): `key` is exactly one row of `family`. A
/// `0x03` key is the system scope's with one realm ID; a `0x05` key the system scope's with one realm ID and one
/// non-empty escaped login; a `0x04` key any administrative scope's with one principal ID; a `0x25` key any
/// administrative scope's with one principal ID and one credential ID; a `0x28` and a `0x29` key as under
/// `ClusterSessionRead` ([`exact_session_key`]). Nothing may follow the tuple, so no key names a range or prefix. Which
/// home the `0x04` and `0x25` reads use, and that it is the `0x05` entry's, is CP-019's to enforce (the lookup takes it
/// from that entry only), as is the binding of the `0x28` and `0x29` rows to the locked `0x04` and `0x25` (nv-stx5's
/// ruling Q3 (b)); [`family_admitted`] has already narrowed each purpose to its own families and operations.
// SEAM-03 INV-MD-02: (nv-stx5's rulings Q2 and Q3) exact gets and exact inserts only; a forged or widened key never
// reaches the store
fn exact_account_key(family: u8, key: &[u8]) -> bool {
    if matches!(family, FAMILY_CREDENTIAL_HASH_INDEX | FAMILY_SESSION) {
        return exact_session_key(family, key);
    }
    let Ok((h, mut r)) = read_header(key) else {
        return false;
    };
    if h.domain != DomainClass::Administrative || h.family != family || h.record_family != family {
        return false;
    }
    let system = h.admin_scope == Some(AdminScope::System);
    let tuple = match family {
        FAMILY_PRODUCT_REALM => system && r.id().is_ok(),
        FAMILY_PRINCIPAL_BY_LOGIN_NAME => {
            system && r.id().is_ok() && r.esc().is_ok_and(|l| !l.is_empty())
        }
        FAMILY_PRINCIPAL => h.admin_scope.is_some() && r.id().is_ok(),
        FAMILY_LOCAL_CREDENTIAL => h.admin_scope.is_some() && r.id().is_ok() && r.id().is_ok(),
        _ => false,
    };
    tuple && r.finish().is_ok()
}

/// Under `CredentialReset` (S4.10 P2 (a)): `key` is exactly one row of `family` the scope may name. A `0x04` key is
/// `01 20 01 ‖ tenant ‖ 04 ‖ target`; a `0x25` key `01 20 01 ‖ tenant ‖ 25 ‖ target ‖ credential_id`; a `0x27` key
/// `01 20 01 ‖ tenant ‖ 27 ‖ credential_id`; a `0x05` key the system scope's with one realm ID and one non-empty
/// escaped login. Nothing may follow the tuple, so no key names a range, a prefix, another principal or another home.
// SEAM-03 INV-MD-02: (S4.10 P2 (a)) a forged or widened key never reaches the store
fn exact_reset_key(tenant: &[u8; 16], target: &[u8; 16], family: u8, key: &[u8]) -> bool {
    let Ok((h, mut r)) = read_header(key) else {
        return false;
    };
    if h.domain != DomainClass::Administrative || h.family != family || h.record_family != family {
        return false;
    }
    let own = h.admin_scope == Some(AdminScope::Tenant(*tenant));
    let tuple = match family {
        FAMILY_PRINCIPAL => own && r.id().is_ok_and(|p| p == *target),
        FAMILY_LOCAL_CREDENTIAL => own && r.id().is_ok_and(|p| p == *target) && r.id().is_ok(),
        FAMILY_CREDENTIAL_RESET => own && r.id().is_ok(),
        FAMILY_PRINCIPAL_BY_LOGIN_NAME => {
            h.admin_scope == Some(AdminScope::System)
                && r.id().is_ok()
                && r.esc().is_ok_and(|l| !l.is_empty())
        }
        _ => false,
    };
    tuple && r.finish().is_ok()
}

/// The cursor body of a `0x72` record, through its own codec (`None` for any other record or a body that fails it).
/// (S3.9 slice 5) The class string of an OutboxEvent `0x70` body, through its own codec (`None` for any other record
/// or a body that fails it).
fn outbox_type_of<R: Record>(v: &R) -> Option<String> {
    if R::FAMILY != FAMILY_OUTBOX_EVENT {
        return None;
    }
    let mut body = Vec::new();
    v.encode_body(&mut body).ok()?;
    <OutboxEvent as Record>::decode_body(&body, <OutboxEvent as Record>::SCHEMA_VERSION)
        .ok()
        .map(|e| e.r#type)
}

fn cursor_of<R: Record>(v: &R) -> Option<OutboxConsumer> {
    if R::FAMILY != FAMILY_OUTBOX_CONSUMER {
        return None;
    }
    let mut body = Vec::new();
    v.encode_body(&mut body).ok()?;
    <OutboxConsumer as Record>::decode_body(&body, <OutboxConsumer as Record>::SCHEMA_VERSION).ok()
}

/// (S4.19 T3) The encoded body of an infrastructure BudgetGrant `0x0A` record (`None` for any other record or a body
/// that fails its codec): what the envelope's compare-and-set rewrite is held to.
fn budget_body<R: Record>(v: &R) -> Option<Vec<u8>> {
    if R::DOMAIN != DomainClass::Infrastructure || R::FAMILY != FAMILY_BUDGET_GRANT {
        return None;
    }
    let mut body = Vec::new();
    v.encode_body(&mut body).ok()?;
    Some(body)
}

/// The body of a namespace Idempotency `0x0B` record, through its own codec (`None` for any other record, the
/// infrastructure IngressGroup `0x0B` included, or a body that fails it).
fn idempotency_of<R: Record>(v: &R) -> Option<IdempotencyRecord> {
    if R::DOMAIN != DomainClass::Namespace || R::FAMILY != FAMILY_IDEMPOTENCY {
        return None;
    }
    let mut body = Vec::new();
    v.encode_body(&mut body).ok()?;
    <IdempotencyRecord as Record>::decode_body(&body, <IdempotencyRecord as Record>::SCHEMA_VERSION)
        .ok()
}

/// (S3.6 slice 4) The body of a namespace S3Credential `0x08` record, through its own codec (`None` for any other record
/// or a body that fails it).
/// (S2.x-M2) An administrative TenantRecord `0x01` record's body, through its own codec (`None` for any other record or
/// a body that fails it).
fn tenant_record_of<R: Record>(v: &R) -> Option<crate::records::tenant_record::TenantRecord> {
    use crate::records::tenant_record::TenantRecord;
    if R::DOMAIN != DomainClass::Administrative || R::FAMILY != FAMILY_TENANT_RECORD {
        return None;
    }
    let mut body = Vec::new();
    v.encode_body(&mut body).ok()?;
    <TenantRecord as Record>::decode_body(&body, <TenantRecord as Record>::SCHEMA_VERSION).ok()
}

/// (S2.x-M2; XO order of 22 November 2026) Under an add-credential scope: whether `v` is exactly the tenant root's
/// principal mirror the backfill writes, the row a namespace create writes since S2.x-M: the grant principal,
/// generation 1, `LocalUser`, home `Tenant(scope tenant)`, membership `Active`, as a PrincipalMirror record (its
/// schema, never an NsPolicy stripe's). Any other value (another principal, generation, kind, home or state) is
/// refused.
// SEAM-03 INV-MD-16: the one insert carries only this exact row, never another value
fn backfills_root_mirror<R: Record>(arm: &CredentialArm, v: &R) -> bool {
    use crate::records::principal_mirror::PrincipalMirror;
    let want = PrincipalMirror::new(
        &arm.principal,
        1,
        nv_stx_types::principal::PrincipalKind::LocalUser,
        nv_stx_types::principal::PrincipalHome::Tenant(arm.tenant),
        true,
    );
    let (mut got, mut exact) = (Vec::new(), Vec::new());
    R::SCHEMA_ID == <PrincipalMirror as Record>::SCHEMA_ID
        && R::SCHEMA_VERSION == <PrincipalMirror as Record>::SCHEMA_VERSION
        && v.encode_body(&mut got).is_ok()
        && want.encode_body(&mut exact).is_ok()
        && got == exact
}

fn credential_of<R: Record>(v: &R) -> Option<S3CredentialBody> {
    if R::DOMAIN != DomainClass::Namespace || R::FAMILY != FAMILY_S3_CREDENTIAL {
        return None;
    }
    let mut body = Vec::new();
    v.encode_body(&mut body).ok()?;
    <S3CredentialBody as Record>::decode_body(&body, <S3CredentialBody as Record>::SCHEMA_VERSION)
        .ok()
}

/// (S3.6 slice 4) A namespace S3CredentialById `0x45` record's body, through its own codec (`None` for any other record
/// or a body that fails it).
fn by_id_of<R: Record>(v: &R) -> Option<S3CredentialById> {
    if R::DOMAIN != DomainClass::Namespace || R::FAMILY != FAMILY_S3_CREDENTIAL_BY_ID {
        return None;
    }
    let mut body = Vec::new();
    v.encode_body(&mut body).ok()?;
    <S3CredentialById as Record>::decode_body(&body, <S3CredentialById as Record>::SCHEMA_VERSION)
        .ok()
}

/// The body of a `0x28` record, through its own codec (`None` for any other record or a body that fails it).
fn session_of<R: Record>(v: &R) -> Option<ClusterSessionRecord> {
    if R::FAMILY != FAMILY_SESSION {
        return None;
    }
    let mut body = Vec::new();
    v.encode_body(&mut body).ok()?;
    <ClusterSessionRecord as Record>::decode_body(
        &body,
        <ClusterSessionRecord as Record>::SCHEMA_VERSION,
    )
    .ok()
}

/// The body of a `0x43` record, through its own codec (`None` for any other record or a body that fails it).
/// `body` decoded as `T` at its current schema version, `None` when it does not decode (refused by the caller).
fn decoded<T: Record>(body: &[u8]) -> Option<T> {
    T::decode_body(body, T::SCHEMA_VERSION).ok()
}

/// The body of a namespace DestinationGrant `0x44` record, through its own codec (`None` for any other record or a body
/// that fails it).
fn grant_of<R: Record>(v: &R) -> Option<crate::records::destination_grant::DestinationGrant> {
    use crate::records::destination_grant::DestinationGrant;
    if R::DOMAIN != DomainClass::Namespace || R::FAMILY != FAMILY_DESTINATION_GRANT {
        return None;
    }
    let mut body = Vec::new();
    v.encode_body(&mut body).ok()?;
    <DestinationGrant as Record>::decode_body(&body, <DestinationGrant as Record>::SCHEMA_VERSION)
        .ok()
}

fn binding_of<R: Record>(v: &R) -> Option<NamespaceRoleBinding> {
    if R::FAMILY != FAMILY_NAMESPACE_ROLE_BINDING {
        return None;
    }
    let mut body = Vec::new();
    v.encode_body(&mut body).ok()?;
    <NamespaceRoleBinding as Record>::decode_body(
        &body,
        <NamespaceRoleBinding as Record>::SCHEMA_VERSION,
    )
    .ok()
}

/// The body of a namespace Job `0x82` record, through its own codec (`None` for any other record or a body that fails
/// it).
fn job_of<R: Record>(v: &R) -> Option<Job> {
    if R::DOMAIN != DomainClass::Namespace || R::FAMILY != FAMILY_JOB {
        return None;
    }
    let mut body = Vec::new();
    v.encode_body(&mut body).ok()?;
    <Job as Record>::decode_body(&body, <Job as Record>::SCHEMA_VERSION).ok()
}

/// The body of an OutboxEvent `0x70` record, through its own codec (`None` for any other record or a body that fails
/// it).
fn outbox_of<R: Record>(v: &R) -> Option<OutboxEvent> {
    if R::DOMAIN != DomainClass::Namespace || R::FAMILY != FAMILY_OUTBOX_EVENT {
        return None;
    }
    let mut body = Vec::new();
    v.encode_body(&mut body).ok()?;
    <OutboxEvent as Record>::decode_body(&body, <OutboxEvent as Record>::SCHEMA_VERSION).ok()
}

/// The body of an OutboxPartitionHead `0x71` record, through its own codec (`None` for any other record or a body that
/// fails it).
fn head_of<R: Record>(v: &R) -> Option<OutboxPartitionHead> {
    if R::DOMAIN != DomainClass::Namespace || R::FAMILY != FAMILY_OUTBOX_PARTITION_HEAD {
        return None;
    }
    let mut body = Vec::new();
    v.encode_body(&mut body).ok()?;
    <OutboxPartitionHead as Record>::decode_body(
        &body,
        <OutboxPartitionHead as Record>::SCHEMA_VERSION,
    )
    .ok()
}

/// A job state that ends the job (SEAM-16 §3.18.1): succeeded, dead-letter or cancelled.
const fn terminal(s: JobState) -> bool {
    matches!(
        s,
        JobState::Succeeded | JobState::DeadLetter | JobState::Cancelled
    )
}

/// (S3.7 task 4a) The JobId of `e` when it is the one outbox event a `FeedDelivery` transaction may insert: partition 0,
/// class `audit.required`, carrying a SEAM-18 event that its codec accepts, of kind `ext.job.finished`, by the system
/// actor `storage` (SEAM-14 condition 2: never a principal under a grant). `None` for anything else.
fn job_finished_of(e: &OutboxEvent) -> Option<Vec<u8>> {
    use nv_stx_telemetry::audit::proto::{actor::Actor as ActorForm, audit_details::Details};
    if e.partition != 0 || class_of(&e.r#type) != Some(EventClass::AuditRequired) {
        return None;
    }
    let d = nv_stx_telemetry::audit::decode(&e.data).ok()?;
    let ev = d.event();
    if ev.kind_code != nv_stx_telemetry::audit::kinds::EXT_JOB_FINISHED {
        return None;
    }
    match ev.actor.as_ref().and_then(|a| a.actor.as_ref()) {
        Some(ActorForm::System(s)) if s.service == "storage" => {}
        _ => return None,
    }
    match ev.details.as_ref().and_then(|x| x.details.as_ref()) {
        Some(Details::ExtJobFinished(j)) => Some(j.job_id.clone()),
        _ => None,
    }
}

/// (S4.32 S6r PR C, nv-stx-6e's L1) The `top.protection.rows_lost` event's two actions (nv-stx3's SEAM-18 allocation
/// of 22 November 2026, `tools/xtask/src/audit_codes.rs`): the same codes as storage's `lost_rows::audit` constants of
/// these names, which this crate cannot import (it sits below the service).
const ACTION_ROWS_LOST_RAISED: u32 = 155;
const ACTION_ROWS_LOST_CLEARED: u32 = 156;

/// (S4.32 S6r PR C) Whether `e` is the one outbox event a `ProtectionAudit` transaction may insert: partition 0, class
/// `audit.required`, carrying a SEAM-18 event that its codec accepts, of kind `top.protection.rows_lost`, by the system
/// actor `storage` (never a principal under a grant), with action [`ACTION_ROWS_LOST_RAISED`] or
/// [`ACTION_ROWS_LOST_CLEARED`].
fn rows_lost_event(e: &OutboxEvent) -> bool {
    use nv_stx_telemetry::audit::proto::actor::Actor as ActorForm;
    if e.partition != 0 || class_of(&e.r#type) != Some(EventClass::AuditRequired) {
        return false;
    }
    let Ok(d) = nv_stx_telemetry::audit::decode(&e.data) else {
        return false;
    };
    let ev = d.event();
    ev.kind_code == nv_stx_telemetry::audit::kinds::TOP_PROTECTION_ROWS_LOST
        && matches!(
            ev.action,
            ACTION_ROWS_LOST_RAISED | ACTION_ROWS_LOST_CLEARED
        )
        && matches!(
            ev.actor.as_ref().and_then(|a| a.actor.as_ref()),
            Some(ActorForm::System(s)) if s.service == "storage"
        )
}

// the hand-written allow-list over every family code (ruling D3), and the cursor rules
#[cfg(test)]
mod tests;
