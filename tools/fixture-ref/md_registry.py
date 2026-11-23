# SEAM-03 record family registry: derive, check and exercise (MASTER_PLAN §9.2.5 F24; SEAM-03 §3.5 rules).
#
# The seam document's §3.4.4-§3.4.7 tables are the contract. This tool renders them into
#   schemas/records/md/key-layout.v1.toml              (the machine-readable registry, SEAM-03 header row)
#   crates/nv-stx-metadata/src/families_table.rs       (the generated Rust table, never hand-edited)
# and emits one golden key fixture per family plus negative fixtures under
#   schemas/records/md/fixtures/family-keys/v1/
# with its own component encoder (it never calls the Rust codec).
#
#   python3 -I tools/fixture-ref/md_registry.py --write   regenerate all three outputs
#   python3 -I tools/fixture-ref/md_registry.py --check   fail if any committed output differs from the document
#   python3 -I tools/fixture-ref/md_registry.py --check-lead [--doc PATH]   the order-free check the tests run: the
#       document may lead (extra rows, a new Version), the committed registry may not disagree with it
# --check and --check-lead also refuse a schema_id shared by two bodies in the TOML or the workspace's Rust sources
# (schema_id_dups; the document's §3.6.11 table is refused by body_schemas).
#
# Irregular rows get a named shape (reviewed by hand, listed in SHAPE below); every other tuple is normalised from
# the table cell: parenthetical SEAM type notes dropped, bare ID names become id128, `inv_u64(x)` becomes x:inv_u64.
import os, re, sys

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
DOC = os.path.join(ROOT, "PLANS/architecture/seams/SEAM-03-metadata-store.md")
TOML = os.path.join(ROOT, "schemas/records/md/key-layout.v1.toml")
RUST = os.path.join(ROOT, "crates/nv-stx-metadata/src/families_table.rs")
FIX = os.path.join(ROOT, "schemas/records/md/fixtures/family-keys/v1")
DOMAINS = (("3.4.4", "namespace", 3, 0x30), ("3.4.5", "infrastructure", 3, 0x10),
           ("3.4.6", "administrative", 4, 0x20), ("3.4.7", "deployment", 3, 0x40))
SHAPE = {("namespace", 0x05): "policy-stripe", ("namespace", 0x07): "identity-mapping",
         ("namespace", 0x60): "quota-scope", ("namespace", 0x61): "quota-scope", ("namespace", 0x63): "quota-scope",
         ("namespace", 0x64): "quota-scope",
         ("namespace", 0x80): "plugin-binding", ("namespace", 0x81): "processing-state",
         ("namespace", 0xB0): "backup-record", ("infrastructure", 0x0A): "budget-grant",
         ("administrative", 0x0C): "account-mapping", ("namespace", 0xE7): "object-group",
         ("namespace", 0x1A): "read-lease", ("administrative", 0x16): "interval-usage",
         ("administrative", 0x18): "level-carry"}
# Rows the code carries ahead of the document (order-free, CLAUDE.md "contracts follow code"): each is used only while
# the document has no row for its (domain, tag); the daily docs PR adds the row and this entry then stops applying.
PENDING = [dict(domain="namespace", tag=0xE7, name="ObjectGroup",
                tuple=["bucket_id:id128", "key:esc", "family:u8"], alt=[], shape="object-group", optional=False),
           # D37 K2 (K-2): a record's RecordOwner intent row, the object its grouped directory entry lives under
           dict(domain="namespace", tag=0x2B, name="RecordOwner",
                tuple=["record_id:id128"], alt=[], shape="plain", optional=False),
           # q90 Q1 (XO ruling under the operator's standing order, 10 Nov 2026): one node's NodeWindow row, the
           # buckets its one-sync window has pending and its mark; the §3.4.4 row follows in the daily docs PR
           dict(domain="namespace", tag=0x1B, name="NodeWindow",
                tuple=["node_id:id128"], alt=[], shape="plain", optional=False),
           # P9 9b-1: the system-scope first-tenant bootstrap latch (tuple none); tag cleared with nv-stx5 and nv-stx
           # (10 Nov 2026); the §3.4.6 row follows in the daily docs PR
           dict(domain="administrative", tag=0x2B, name="ClusterBootstrap",
                tuple=[], alt=[], shape="plain", optional=False),
           # S6.23 slice C1 (the writer lease, S6.22 design v5 §5.5): one storage node's MemberLease row, its one-sync
           # writer lease and membership heartbeat; tag cleared against main and every open PR branch (15 Nov 2026);
           # the §3.4.5 row follows in the daily docs PR
           dict(domain="infrastructure", tag=0x21, name="MemberLease",
                tuple=["node_id:id128"], alt=[], shape="plain", optional=False),
           # S6.23 membership slice M2: the cluster's one ClusterMembership row (tuple none); tag cleared against main
           # and every origin branch (15 Nov 2026); the §3.4.5 row follows in the daily docs PR
           dict(domain="infrastructure", tag=0x22, name="ClusterMembership",
                tuple=[], alt=[], shape="plain", optional=False),
           # S6.23 (the SEAM-03 owner's md.cleared_at gate): one storage node's NodeMdCapabilities row, the metadata
           # capabilities its binary supports at its lease generation; tag cleared against main and every open PR
           # branch (18 Nov 2026); the §3.4.5 row follows in the daily docs PR
           dict(domain="infrastructure", tag=0x23, name="NodeMdCapabilities",
                tuple=["node_id:id128"], alt=[], shape="plain", optional=False),
           # S6.23 (b2) (the SEAM-03 owner's yes, 18 Nov 2026): one bucket's UnstampedDeleteMark row, its latest
           # head-clearing write with no order stamp; tag cleared against main and every open PR branch (18 Nov 2026);
           # the §3.4.4 row follows in the daily docs PR
           dict(domain="namespace", tag=0x1C, name="UnstampedDeleteMark",
                tuple=["bucket_id:id128"], alt=[], shape="plain", optional=False),
           # S6.23 (b2): the cluster's one DeleteMarkFloor row, the S6.23 floor (tuple none); tag cleared against main
           # and every open PR branch (18 Nov 2026); the §3.4.5 row follows in the daily docs PR
           dict(domain="infrastructure", tag=0x24, name="DeleteMarkFloor",
                tuple=[], alt=[], shape="plain", optional=False),
           # S6.23 MAJOR-B (H2 ruled (A), the SEAM-03 owner nv-stx5's yes of 18 Nov 2026): one key a returning node
           # still holds unpublished, the ObjectHead key tail under its own tag; the §3.4.4 row follows in the daily
           # docs PR
           dict(domain="namespace", tag=0x1D, name="HeldKeyMarker",
                tuple=["bucket_id:id128", "key:esc"], alt=[], shape="plain", optional=False),
           # S4.2-C (nv-stx7's SEAM-14 owner ruling of 18 November 2026, SEAM-03 approval): the System scope's one
           # single-use "first super-admin granted" marker (tuple none); tag cleared against main and every origin
           # branch (18 November 2026); the §3.4.6 row follows in the daily docs PR
           dict(domain="administrative", tag=0x2C, name="SystemFirstGrant",
                tuple=[], alt=[], shape="plain", optional=False),
           # S4.19 metering-on follow-up (XO GO, SEAM-21 owner nv-stx8's ruling of 19 Nov 2026; SEAM-03 family owner
           # nv-stx5): one metered growth of an unlimited bucket, keyed by its commit so two commits never share a key;
           # tag 0x64 confirmed free; the §3.4.4 row follows in the daily docs PR
           dict(domain="namespace", tag=0x64, name="UsageDelta",
                tuple=["scope_kind:u8", "scope_id:id128", "dimension:u16", "commit_id:id128"], alt=[],
                shape="quota-scope", optional=False),
           # S4.20 P1b-1 (SEAM-03 owner nv-stx5's yes with changes, 18 Nov 2026): the first four SEAM-25 administrative
           # families of the reserved 0x10-0x1F range, CP-023's intake ledger (SEAM-25 §3.24; tuples from
           # schemas/records/bil/families.v1.toml); the §3.4.6 rows follow in the daily docs PR. IntervalUsage's
           # bucket_id and principal_id are zero when absent (a meter with no bucket; an anonymous principal)
           dict(domain="administrative", tag=0x14, name="IntakeCursor",
                tuple=["namespace_id:id128", "cursor_kind:u8", "cursor_key:esc"], alt=[], shape="plain",
                optional=False),
           dict(domain="administrative", tag=0x15, name="UsageBatch",
                tuple=["namespace_id:id128", "cursor_kind:u8", "cursor_key:esc", "to_position:u64"], alt=[],
                shape="plain", optional=False),
           dict(domain="administrative", tag=0x16, name="IntervalUsage",
                tuple=["interval_start_ms:u64", "meter_ordinal:u16", "namespace_id:id128", "bucket_id:id128",
                       "principal_kind:u8", "principal_id:id128"], alt=[], shape="interval-usage", optional=False),
           # S4.20 P2-2 (SEAM-03 owner nv-stx5's Q2 yes, 19 Nov 2026, tags free on main and every PR branch): CP-023's
           # interval closure rows, insert-if-absent and compare-and-set only (SEAM-25 §3.24; tuples from
           # schemas/records/bil/families.v1.toml); the §3.4.6 rows follow in the daily docs PR. LevelCarry's bucket_id
           # and principal_id are zero when absent, as IntervalUsage's (the series it carries)
           dict(domain="administrative", tag=0x17, name="IntervalStatus",
                tuple=["namespace_id:id128", "interval_start_ms:u64"], alt=[], shape="plain", optional=False),
           dict(domain="administrative", tag=0x18, name="LevelCarry",
                tuple=["namespace_id:id128", "bucket_id:id128", "principal_id:id128", "meter_ordinal:u16"], alt=[],
                shape="level-carry", optional=False),
           dict(domain="administrative", tag=0x1A, name="GapRecord",
                tuple=["namespace_id:id128", "gap_id:id128"], alt=[], shape="plain", optional=False),
           # S4.20 P2-5 (SEAM-03 owner nv-stx5's Q4 yes, 19 Nov 2026): CP-023's late-evidence UsageCorrection, INSERT-ONLY
           # (no replace, no delete), ADMINISTRATIVE domain (the namespace-domain 0x1B NodeWindow is another family);
           # tuple from schemas/records/bil/families.v1.toml (SEAM-25 owner ruling: namespace first)
           dict(domain="administrative", tag=0x1B, name="UsageCorrection",
                tuple=["namespace_id:id128", "interval_start_ms:u64", "correction_id:id128"], alt=[], shape="plain",
                optional=False),
           # S4.20 P3 prerequisite (XO ruling of 23 Nov 2026; SEAM-03 co-owner read: nv-stx5): CP-023's Invoice (tenant
           # scope) and BillingSystem (system scope), written only by its management ROUTE, insert-if-absent and
           # compare-and-set only; tuples from schemas/records/bil/families.v1.toml; the §3.4.6 rows follow in the daily
           # docs PR
           dict(domain="administrative", tag=0x1C, name="Invoice",
                tuple=["invoice_id:id128"], alt=[], shape="plain", optional=False),
           dict(domain="administrative", tag=0x1F, name="BillingSystem",
                tuple=["kind:u8", "key:esc"], alt=[], shape="plain", optional=False),
           # S4.20 P4a: CP-023's BillingDocument (tenant scope; credit notes doc_kind 2 and payment records doc_kind 3),
           # written only by its management ROUTE, insert-only; tuple from schemas/records/bil/families.v1.toml; the
           # §3.4.6 row follows in the daily docs PR
           # (S4.20 P4b1, the XO's ruling on #4069's MED) keyed per invoice: doc_kind ‖ invoice_id ‖ doc_id
           dict(domain="administrative", tag=0x1E, name="BillingDocument",
                tuple=["doc_kind:u8", "invoice_id:id128", "doc_id:id128"], alt=[], shape="plain", optional=False),
           # S4.20 P4b1: CP-023's InvoiceInputPage (tenant scope; a finalized invoice's paged calculation inputs),
           # written once by its finalize ROUTE commit, insert-only; tuple from schemas/records/bil/families.v1.toml;
           # the §3.4.6 row follows in the daily docs PR
           dict(domain="administrative", tag=0x1D, name="InvoiceInputPage",
                tuple=["invoice_id:id128", "page:u32"], alt=[], shape="plain", optional=False),
           # S4.2-D (the XO's and nv-stx7's SEAM-14 rulings of 18 November 2026, SEAM-03 approval): the cluster's one
           # system-home root record (tuple none); tag cleared against main and every origin branch (18 November
           # 2026); the §3.4.6 row follows in the daily docs PR
           dict(domain="administrative", tag=0x2D, name="SystemRoot",
                tuple=[], alt=[], shape="plain", optional=False),
           # OQ-D0-17 (B) slice 3, pilot HIGH-2 (the SEAM-03 owner's yes for one infrastructure roll-lease key): the
           # cluster's one MetaRollLease row (tuple none), read and written only by CP-019 for the agent's MetaRoll
           # role; tag cleared against main and every open PR branch (20 Nov 2026); the §3.4.5 row follows in the daily
           # docs PR
           dict(domain="infrastructure", tag=0x25, name="MetaRollLease",
                tuple=[], alt=[], shape="plain", optional=False),
           # S3.6 slice 1b (EN-D2-07; SEAM-03 owner nv-stx5's condition (iii)): the per-tenant NamespaceNameIndex, a
           # namespace name unique within its tenant (tenant scope, key the canonical SEAM-02 NamespaceName); tag 0x2E
           # cleared against main and every open PR branch (0x2D is SystemRoot's on #2957/#3116, 20 November 2026);
           # the §3.4.6 row follows in the daily docs PR
           dict(domain="administrative", tag=0x2E, name="NamespaceNameIndex",
                tuple=["name:esc"], alt=[], shape="plain", optional=False),
           # S4.10b2-1 (nv-stx's SEAM-03 ruling of 22 November 2026, Q1): one (namespace, security domain) key-domain
           # registration, SecurityDomainRegistration; tag 0xC3 cleared against main and every origin branch (22
           # November 2026); the §3.4.4 row follows in the daily docs PR
           dict(domain="namespace", tag=0xC3, name="SecurityDomainRegistration",
                tuple=["security_domain:id128"], alt=[], shape="plain", optional=False)]
# Body schemas the code carries ahead of the §3.6.11 table (order-free, as PENDING): each is used only while the
# document lists no body for its (domain, tag); the daily docs PR adds the §3.6.11 row and the entry then stops applying.
# (domain, tag) -> [(schema_id, schema_version, message, file)].
PENDING_BODIES = {
    # S4.7 S1 (WP-D3-07; SEAM-03 owner's ruling of 14 November 2026, item 1): SEAM-14 §3.9 role bindings, both
    # messages in one file; never 0x032E-0x0332
    ("administrative", 0x06): [(0x0E02, 1, "RoleBinding", "role-binding.v1.proto")],
    ("namespace", 0x43): [(0x0E01, 1, "NamespaceRoleBinding", "role-binding.v1.proto")],
    # S5.8 slice 1 (SEAM-03 owner nv-stx5's ruling of 15 November 2026, item 1): the infrastructure IngressGroup body,
    # SEAM-12 §3.9 `IngressGroupNet` schema 1 plus SEAM-11's revision; the proto is the path SEAM-12 §3.9 names
    ("infrastructure", 0x0B): [(0x0340, 1, "IngressGroup", "schemas/records/ingress-group.v1.proto")],
    # S4.21 5a: the assignment records behind AppendMeterCheckpoint's acceptance rule (pilot allocations 0x0343 and
    # 0x0344, checked free against main and every open PR branch, 17 November 2026)
    ("infrastructure", 0x0E): [(0x0343, 1, "ServiceAssignment", "service-assignment.v1.proto")],
    ("infrastructure", 0x11): [(0x0344, 1, "TelemetryAssignment", "telemetry-assignment.v1.proto")],
    # q192 G5 PR3 part A (the SEAM-03 owner nv-stx5's and the XO's ruling): the infrastructure Pool 0x08 record, a pool's
    # POOL.desc identity and registration row (0x0355; 0x0354 is held by an open branch, 0x0355 checked free against main
    # and every origin/PR branch, 23 November 2026)
    ("infrastructure", 0x08): [(0x0355, 1, "PoolRecord", "pool.v1.proto")],
    # S4.20 P1b-1: SEAM-25's intake ledger bodies (OD-BIL-12: 0x19xx), the owner's own proto files (§3.6.11: MD keeps
    # no copy)
    ("administrative", 0x14): [(0x1901, 1, "IntakeCursor", "schemas/records/bil/intake-cursor.v1.proto")],
    ("administrative", 0x15): [(0x1902, 1, "UsageBatch", "schemas/records/bil/usage-batch.v1.proto")],
    ("administrative", 0x16): [(0x1903, 1, "IntervalUsage", "schemas/records/bil/interval-usage.v1.proto")],
    ("administrative", 0x1A): [(0x1904, 1, "GapRecord", "schemas/records/bil/gap-record.v1.proto")],
    # S4.20 P2-2: the interval closure bodies (S4.20 P2-1's 0x1905, 0x1906)
    ("administrative", 0x17): [(0x1905, 1, "IntervalStatus", "schemas/records/bil/interval-status.v1.proto")],
    ("administrative", 0x18): [(0x1906, 1, "LevelCarry", "schemas/records/bil/level-carry.v1.proto")],
    # S4.20 P2-5: the UsageCorrection body
    ("administrative", 0x1B): [(0x1907, 1, "UsageCorrection", "schemas/records/bil/usage-correction.v1.proto")],
    # S4.20 P3 prerequisite: the Invoice and BillingSystem bodies
    ("administrative", 0x1C): [(0x1908, 1, "Invoice", "schemas/records/bil/invoice.v1.proto")],
    ("administrative", 0x1F): [(0x1909, 1, "BillingSystem", "schemas/records/bil/billing-system.v1.proto")],
    # S4.20 P4a: the BillingDocument body (credit notes and payment records)
    ("administrative", 0x1E): [(0x190A, 1, "BillingDocument", "schemas/records/bil/billing-document.v1.proto")],
    # S4.20 P4b1: the InvoiceInputPage body (a finalized invoice's paged inputs)
    ("administrative", 0x1D): [(0x190B, 1, "InvoiceInputPage", "schemas/records/bil/invoice-input-page.v1.proto")],
    # S85 (the SEAM-03 owner nv-stx5's ruling of 19 November 2026): one plugin binding's private state key, SEAM-16
    # §3.12.4; 0x034A is HeldKeyMarker's, the next free is 0x034C
    ("namespace", 0x85): [(0x034B, 1, "BindingStateValue", "binding-state.v1.proto")],
    # S4.10b2-1 (nv-stx's SEAM-03 ruling of 22 November 2026, Q1): the SecurityDomainRegistration 0xC3 body, 0x0353
    # (0x0351 is held by an open branch; 0x0353-0x0358 checked free against main and every origin branch)
    ("namespace", 0xC3): [(0x0353, 1, "SecurityDomainRegistration", "security-domain-registration.v1.proto")],
    # S4.10a (WP-D3-10; SEAM-02/SEAM-03 owner nv-stx's ruling of 22 November 2026, Q1): the BucketEncryptionProfile
    # 0xC1 body is SEAM-02's bucket-encryption-profile.v1 DM-CBE bytes verbatim, under SEAM-02's high byte 0x02
    ("namespace", 0xC1): [(0x0201, 1, "BucketEncryptionProfile", "crates/nv-stx-types/src/profile/bucket.rs")],
}
# The administrative families whose pending bodies carry SEAM-25's high byte 0x19 (S4.20 P1b-1, P2-2, P2-5), and nothing
# else may (S4.20 P3 prerequisite 0x1C, 0x1F; S4.20 P4a 0x1E; S4.20 P4b1 0x1D).
BILLING_BODIES = (0x14, 0x15, 0x16, 0x17, 0x18, 0x1A, 0x1B, 0x1C, 0x1D, 0x1E, 0x1F)
# Rows whose §3.4.4 cell describes the tuple in prose (no backticked components): the tuple, reviewed by hand. The
# ReadLease row (#1140) is the leased record's family byte followed by that record's own key remainder, which the
# read-lease shape validates as that family's key.
PROSE_TUPLE = {("namespace", 0x1A): ["family:u8"]}
# The leased families the ReadLease cell lists (§3.4.4 0x1A); the read-lease shape refuses any other inner family.
READ_LEASED = (0x03, 0x05, 0x06, 0x08, 0x10, 0x11, 0x15, 0x20, 0x22, 0x45, 0x81)
TYPES = ("id128", "u8", "u16", "u32", "u64", "inv_u64", "esc", "digest", "typed_value")
RUST_TY = {"id128": "Id", "u8": "U8", "u16": "U16", "u32": "U32", "u64": "U64", "inv_u64": "InvU64", "esc": "Esc",
           "digest": "Digest", "typed_value": "Typed"}
RUST_DOM = {"namespace": "Namespace", "infrastructure": "Infrastructure", "administrative": "Administrative",
            "deployment": "Deployment"}


def strip_parens(cell):
    out, tick, depth = [], False, 0
    for ch in cell:
        if ch == "`":
            tick = not tick
        if not tick and ch == "(":
            depth += 1
            continue
        if not tick and ch == ")" and depth:
            depth -= 1
            continue
        if depth == 0:
            out.append(ch)
    return "".join(out)


def components(cell):
    if cell.startswith("(none)"):
        return []
    comps = []
    for tok in re.findall(r"`([^`]+)`", strip_parens(cell).split(";")[0]):
        m = re.fullmatch(r"inv_u64\(([a-z_]+)\)", tok)
        if m:
            comps.append(f"{m.group(1)}:inv_u64")
        elif re.fullmatch(r"[a-z_]+:[a-z0-9_]+", tok):
            comps.append(tok)
        elif tok in ("digest", "typed_value"):
            comps.append(f"{tok}:{tok}")
        elif re.fullmatch(r"[a-z_]+", tok):
            comps.append(f"{tok}:id128")
    for c in comps:
        assert c.split(":")[1] in TYPES, f"unknown component type in {c!r}"
    return comps


def rows(exact=True):
    text = open(DOC, encoding="utf-8").read()
    out = []
    for sec, dom, col, _ in DOMAINS:
        s = text.split(f"#### {sec} ", 1)[1].split("\n#### ", 1)[0]
        for line in s.split("\n"):
            c = [x.strip() for x in re.split(r"(?<!\\)\|", line)]
            if len(c) > col and re.fullmatch(r"`?0x[0-9A-Fa-f]{2}`?", c[1]):
                name = re.sub(r"\s*\(.*\)\s*$", "", c[2]).strip()
                tag = int(c[1].strip("`"), 16)
                shape = SHAPE.get((dom, tag), "plain")
                comps = components(c[col])
                if (dom, tag) in PROSE_TUPLE:
                    # the cell must still be prose: a backticked tuple there replaces this override
                    assert comps == [], f"{dom} 0x{tag:02X}: the document now spells the tuple; drop PROSE_TUPLE"
                    comps = PROSE_TUPLE[(dom, tag)]
                if shape == "read-lease":
                    m = re.search(r"Leased families: ([^.]*)\.", c[col + 2])
                    assert m, "ReadLease row lists no leased families"
                    leased = [int(x, 16) for x in re.findall(r"`0x([0-9A-Fa-f]{2})`", m.group(1))]
                    assert tuple(leased) == READ_LEASED, f"ReadLease leased families {leased} != READ_LEASED"
                tup, alt = (comps[:2], comps[2:]) if shape == "identity-mapping" else (comps, [])
                out.append(dict(domain=dom, tag=tag, name=name, tuple=tup, alt=alt,
                                shape=shape, optional="optional" in c[2]))
    have = {(r["domain"], r["tag"]) for r in out}
    out += [r for r in PENDING if (r["domain"], r["tag"]) not in have]
    # 132 at SEAM-03 v0.1; 133 since 0.16 (namespace 0x45 S3CredentialById); 134 with namespace 0x1A ReadLease (#1140);
    # 135 with the pending ObjectGroup 0xE7 (D37 K-6); 136 with the pending RecordOwner 0x2B (D37 K2); 137 with
    # JobIdempotencyIndex 0x86 (WP-D2-04, #1655; document row since the 10 Nov 2026 docs PR); 138 with the pending
    # NodeWindow 0x1B (q90 Q1); 139 with the pending administrative ClusterBootstrap 0x2B (P9 9b-1); 140 with the
    # pending infrastructure MemberLease 0x21 (S6.23 C1); 141 with the pending infrastructure ClusterMembership 0x22
    # (S6.23 M2); 142 with the pending infrastructure NodeMdCapabilities 0x23 (S6.23 md.cleared_at gate); 144 with the
    # pending namespace UnstampedDeleteMark 0x1C and infrastructure DeleteMarkFloor 0x24 (S6.23 (b2)); 145 with the
    # pending administrative SystemFirstGrant 0x2C (S4.2-C); 146 with the pending namespace UsageDelta 0x64 (S4.19
    # metering-on follow-up); 147 with the pending administrative SystemRoot 0x2D (S4.2-D); 148 with the pending
    # namespace HeldKeyMarker 0x1D (S6.23 MAJOR-B); 149 with the pending infrastructure MetaRollLease 0x25 (OQ-D0-17
    # (B) slice 3); 153 with the pending administrative IntakeCursor 0x14, UsageBatch 0x15, IntervalUsage 0x16 and
    # GapRecord 0x1A (S4.20 P1b-1); 155 with the pending administrative IntervalStatus 0x17 and LevelCarry 0x18 (S4.20
    # P2-2); 156 with the pending administrative UsageCorrection 0x1B (S4.20 P2-5); 157 with the pending administrative
    # NamespaceNameIndex 0x2E (S3.6 slice 1b); 158 with the pending namespace SecurityDomainRegistration 0xC3
    # (S4.10b2-1); 160 with the pending administrative Invoice 0x1C and BillingSystem 0x1F (S4.20 P3 prerequisite);
    # 161 with the pending administrative BillingDocument 0x1E (S4.20 P4a); 162 with the pending administrative
    # InvoiceInputPage 0x1D (S4.20 P4b1).
    # --check-lead lets the document lead: more rows there than in the code is not an error.
    if exact:
        assert len(out) == 162, f"expected 162 families, found {len(out)}"
    return out


def doc_version():
    text = open(DOC, encoding="utf-8").read()
    m = re.search(r"^\| Version \| (\d+\.\d+) ", text, re.M)
    assert m, "no Version row in the seam document"
    return m.group(1)


def body_schemas(fams):
    """§3.6.11 (0.9): `(domain, family) -> [(schema_id, schema_version, message)]`. A row is in the namespace domain
    unless its family cell names another (`Deployment domain `0x40``, #1284). Refuses a duplicate schema_id, a high
    byte other than SEAM-03's 0x03 (SEAM-04's 0x04 and SEAM-18's 0x12 only for their verbatim bodies), and a family
    not registered in its domain."""
    text = open(DOC, encoding="utf-8").read()
    s = text.split("#### 3.6.11 ", 1)[1].split("\n#### ", 1)[0].split("\n### ", 1)[0]
    codes = {f"0x{code:02X}": dom for _, dom, _, code in DOMAINS}
    tags = {(f["domain"], f["tag"]) for f in fams}
    out, seen = {}, set()
    for line in s.split("\n"):
        c = [x.strip() for x in re.split(r"(?<!\\)\|", line)]
        if len(c) > 5 and re.fullmatch(r"`0x[0-9A-Fa-f]{2}`", c[1]) and re.fullmatch(r"`0x[0-9A-Fa-f]{4}`", c[3]):
            tag, sid, ver, msg = int(c[1].strip("`"), 16), int(c[3].strip("`"), 16), int(c[4]), c[5].strip("`")
            m = re.search(r"\b([A-Z][a-z]+) domain `(0x[0-9A-F]{2})`", c[2])
            dom = "namespace"
            if m:
                dom = codes.get(m.group(2))
                assert dom == m.group(1).lower(), f"§3.6.11 0x{tag:02X}: domain {m.group(1)} {m.group(2)} unknown"
            assert (dom, tag) in tags, f"§3.6.11 body for unregistered {dom} family 0x{tag:02X}"
            # §3.5: an MD body's high byte is 0x03; the two verbatim SEAM-04 bodies (ManifestPage 0x20,
            # StripeDescriptor 0x25) carry SEAM-04's 0x04 (0.13), and nothing else may
            if sid >> 8 == 0x04:
                assert tag in (0x20, 0x25), f"schema_id 0x{sid:04X}: 0x04xx only for the verbatim SEAM-04 bodies"
                src = "SEAM-04-persistence-format.md §3.13"
            elif sid >> 8 == 0x12:
                # WP-D0-11 (e) slice 2: the R1 AuditBatch 0x90 stores SEAM-18's §3.8 body verbatim, under SEAM-18's
                # high byte 0x12 (§3.5: the owning seam's number), and nothing else may
                assert tag == 0x90, f"schema_id 0x{sid:04X}: 0x12xx only for the verbatim SEAM-18 AuditBatch"
                src = "schemas/telemetry/audit-batch.v1.proto"
            else:
                assert sid >> 8 == 0x03, f"schema_id 0x{sid:04X}: an MD body's high byte is 0x03"
                m = re.search(r"`([a-z0-9-]+\.v1\.proto)`", c[2])
                # a body that is not protobuf (ReadLease 0x1A, R20) names the Rust source that lays its bytes
                r = re.search(r"`((?:crates|providers)/[A-Za-z0-9_/.-]+\.rs)`", c[2])
                src = m.group(1) if m else r.group(1) if r else "publication.v1.proto"
            assert sid not in seen, f"duplicate schema_id 0x{sid:04X}"
            assert 1 <= ver <= 0xFFFF, f"schema_version {ver} out of range"
            seen.add(sid)
            out.setdefault((dom, tag), []).append((sid, ver, msg, src))
    assert out, "§3.6.11 lists no body schema"
    for (dom, tag), entries in PENDING_BODIES.items():
        if (dom, tag) in out:
            continue  # the document lists the body now: its row applies, this entry no longer does
        assert (dom, tag) in tags, f"pending body for unregistered {dom} family 0x{tag:02X}"
        for sid, ver, msg, src in entries:
            # §3.5: 0x03, or the owning seam's number for a body another seam owns: SEAM-14's role bindings carry 0x0E
            # (the SEAM-03 owner nv-stx5's allocation of 14 November 2026), and nothing else may
            if sid >> 8 == 0x0E:
                assert (dom, tag) in (("administrative", 0x06), ("namespace", 0x43)), (
                    f"pending schema_id 0x{sid:04X}: 0x0Exx only for the SEAM-14 role bindings"
                )
            elif sid >> 8 == 0x02:
                # S4.10a: SEAM-02's high byte only for the BucketEncryptionProfile 0xC1 body (nv-stx's Q1 ruling)
                assert (dom, tag) == ("namespace", 0xC1), (
                    f"pending schema_id 0x{sid:04X}: 0x02xx only for the SEAM-02 BucketEncryptionProfile body"
                )
            elif sid >> 8 == 0x19:
                assert dom == "administrative" and tag in BILLING_BODIES, (
                    f"pending schema_id 0x{sid:04X}: 0x19xx only for the SEAM-25 intake ledger families"
                )
            else:
                assert sid >> 8 == 0x03, f"pending schema_id 0x{sid:04X}: an MD body's high byte is 0x03"
            assert sid not in seen, f"duplicate schema_id 0x{sid:04X}"
            seen.add(sid)
            out.setdefault((dom, tag), []).append((sid, ver, msg, src))
    return out


SCAN_ROOTS = ("crates", "providers", "plugins", "services")
TOML_SCHEMA = re.compile(r'\{ id = 0x([0-9A-Fa-f]{4}), version = \d+, file = "([^"]+)", message = "([^"]+)" \}')
RS_SCHEMA_ID = re.compile(r"\bconst ([A-Z0-9_]*SCHEMA_ID): u16 = ([^;]+);")
RS_IMPL = re.compile(r"^impl(?:<[^>]*>)?\s+(?:[A-Za-z_][A-Za-z0-9_]*::)*([A-Za-z_][A-Za-z0-9_]*)\s+for\s+(\$?[A-Za-z0-9_]+)")
RS_MD_DEP = re.compile(r'^\s*(nv-stx-metadata\s*[=.]|name\s*=\s*"nv-stx-metadata")', re.M)
# The one same-value mirror the scan accepts: nv-stx-telemetry's AuditBatch writer declares the SEAM-18 body's id
# (0x1201) that records/audit_batch.rs declares for MD family 0x90. Both entries must be present with one value, and
# the pair is one claim. Any other name declared twice, or this one with two values, is refused. Never widen this.
MIRROR = {
    ("crates/nv-stx-metadata/src/records/audit_batch.rs", "AUDIT_BATCH_SCHEMA_ID"),
    ("crates/nv-stx-telemetry/src/audit/batch.rs", "AUDIT_BATCH_SCHEMA_ID"),
}


def rs_sources():
    """`(rel_path, md_crate)` for every `.rs` file under SCAN_ROOTS (`target/` and dot directories skipped). A file is
    in an MD crate when its nearest Cargo.toml is nv-stx-metadata's or names it as a dependency: only there can
    `impl Body for` be SEAM-03's `Body` (nv-stx-kms-proto has its own prost `Body` trait and no such dependency).
    tests/ directories and #[cfg(test)] code are scanned too, not skipped: none declares a schema_id today, and a
    fake that shared one would fail this check (closed) rather than escape it."""
    out = []
    for top in SCAN_ROOTS:
        md = {}
        for dirpath, dirs, files in os.walk(os.path.join(ROOT, top)):
            dirs[:] = sorted(d for d in dirs if d != "target" and not d.startswith("."))
            if "Cargo.toml" in files:
                md[dirpath] = bool(RS_MD_DEP.search(open(os.path.join(dirpath, "Cargo.toml"), encoding="utf-8").read()))
            else:
                md[dirpath] = md.get(os.path.dirname(dirpath), False)
            for fn in sorted(f for f in files if f.endswith(".rs")):
                out.append((os.path.relpath(os.path.join(dirpath, fn), ROOT), md[dirpath]))
    return out


def schema_id_dups():
    """§3.5: one `schema_id` per body, over the sources a reader trusts besides the document (whose §3.6.11 table
    `body_schemas` already refuses duplicates in): the committed key-layout.v1.toml `schemas` entries, and the Rust
    sources of the whole workspace (SCAN_ROOTS): every named `const *_SCHEMA_ID: u16`, and every MD `impl Body for`
    with its own `const SCHEMA_ID` naming its body. #1669 DestinationGrant and #1655 JobIdempotencyEntry both took
    0x0321 and every other check stayed green: the TOML lists neither body and the document is a docs PR behind. CP-019's
    READ_LEASE_SCHEMA_ID (read_lease.rs) sits outside src/records. An associated `const SCHEMA_ID` outside an MD `Body`
    impl (a `Record` impl's alias) is not a claim, and a literal there is refused. This does not check that a source
    id appears in the TOML (the TOML follows the document). Returns the problems."""
    bad = []
    toml = {}
    for m in TOML_SCHEMA.finditer(open(TOML, encoding="utf-8").read()):
        toml.setdefault(int(m.group(1), 16), set()).add(f"{m.group(3)} ({m.group(2)})")
    for sid, who in sorted(toml.items()):
        if len(who) > 1:
            bad.append(f"key-layout.v1.toml: duplicate schema_id 0x{sid:04X}: {'; '.join(sorted(who))}")
    named, bodies, impls = {}, [], 0
    for rel, md_crate in rs_sources():
        body = None
        for i, line in enumerate(open(os.path.join(ROOT, rel), encoding="utf-8"), 1):
            t = line.strip()
            if t.startswith("//"):
                continue
            m = RS_IMPL.match(t)
            if m and m.group(1) == "Body" and md_crate:
                impls, body = impls + 1, m.group(2)
            elif t.startswith(("impl ", "impl<")):
                body = None
            m = RS_SCHEMA_ID.search(t)
            if not m:
                assert not re.search(r"\bconst [A-Z0-9_]*SCHEMA_ID: u16 =", t), f"{rel}:{i}: unparsed {t!r}"
                continue
            name, raw, at = m.group(1), m.group(2).strip(), f"{rel}:{i}"
            num = raw.replace("_", "")
            val = int(num, 0) if re.fullmatch(r"0[xX][0-9A-Fa-f]+|\d+", num) else raw.split("::")[-1].strip()
            if name == "SCHEMA_ID":
                if body:
                    bodies.append((body, val, at))
                else:
                    assert not isinstance(val, int), f"{at}: literal `const SCHEMA_ID` outside an MD `impl Body for`"
            else:
                assert isinstance(val, int), f"{at}: named ID {name} is an alias, not a literal"
                named.setdefault(name, []).append((val, at, rel))
    assert impls == len(bodies), f"{impls} MD `impl Body for` sites but {len(bodies)} `const SCHEMA_ID` parsed"
    assert len(bodies) >= 30, f"only {len(bodies)} Body schema IDs found under {', '.join(SCAN_ROOTS)}"
    for name, decls in named.items():
        if len(decls) > 1:
            pair = {(rel, name) for _, _, rel in decls}
            assert pair == MIRROR and len(decls) == 2 and decls[0][0] == decls[1][0], \
                f"named ID {name} declared {len(decls)} times: {'; '.join(at for _, at, _ in decls)}"
    rust, used = {}, set()
    for body, val, at in bodies:
        if isinstance(val, str):
            k = val
            assert k in named, f"{at}: {body} names {val}, not declared in {', '.join(SCAN_ROOTS)}"
            used.add(k)
            val, at = named[k][0][0], f"{k} {named[k][0][1]}"
        rust.setdefault(val, []).append(f"{body} ({at})")
    for name, decls in named.items():
        if name not in used:
            # the MIRROR pair has one value (asserted above): one claim naming both sites
            rust.setdefault(decls[0][0], []).append(f"{name} ({' = '.join(at for _, at, _ in decls)})")
    for sid, who in sorted(rust.items()):
        if len(who) > 1:
            bad.append(f"Rust sources: duplicate schema_id 0x{sid:04X}: {'; '.join(who)}")
    return bad


def q(xs):
    return "[" + ", ".join(f'"{x}"' for x in xs) + "]"


def render_schemas(entries):
    if not entries:
        return "[]"
    return "[" + ", ".join(f'{{ id = 0x{sid:04X}, version = {ver}, file = "{src}", message = "{msg}" }}'
                           for sid, ver, msg, src in entries) + "]"


def render_toml(fams):
    bodies = body_schemas(fams)
    lines = ["# x-nv-stx-seam: SEAM-03", f"# x-nv-stx-seam-version: {doc_version()}",
             "#", "# SEAM-03 record family registry (§3.4.4-§3.4.7; §3.5 rules). GENERATED from the seam document by",
             "# tools/fixture-ref/md_registry.py --write; never edit by hand (the document changes first, then regenerate).",
             "# NamespaceStaging (domain 0x31) uses the namespace tags verbatim. `schemas` lists the (schema_id,",
             "# schema_version) pairs a writer may use for the family, from SEAM-03 §3.6.11; it stays empty until the body",
             "# schema is registered.",
             "", "format = 1", "", "reserved = [",
             '  { domain = "administrative", from = 0x10, to = 0x1F, owner = "SEAM-25" },', "]", "", "family = ["]
    for f in fams:
        alt = f", alt_tuple = {q(f['alt'])}" if f["alt"] else ""
        lines.append(f'  {{ domain = "{f["domain"]}", tag = 0x{f["tag"]:02X}, name = "{f["name"]}", '
                     f'tuple = {q(f["tuple"])}{alt}, shape = "{f["shape"]}", optional = {str(f["optional"]).lower()}, '
                     f'schemas = {render_schemas(bodies.get((f["domain"], f["tag"]), []))} }},')
    lines.append("]")
    return "\n".join(lines) + "\n"


def render_rust(fams):
    head = ["// GENERATED by tools/fixture-ref/md_registry.py --write from SEAM-03 §3.4.4-§3.4.7; never edit by hand.",
            "// `tests/ct_md_registry.rs` checks this table against schemas/records/md/key-layout.v1.toml.", "",
            "use crate::families::{Comp::*, Domain, Family, Shape::*};", "",
            "pub(crate) static FAMILIES: &[Family] = &["]
    body = []
    for f in fams:
        comps = ", ".join(f'("{c.split(":")[0]}", {RUST_TY[c.split(":")[1]]})' for c in f["tuple"])
        shape = "".join(p.capitalize() for p in f["shape"].split("-"))
        body.append(f'    f!(Domain::{RUST_DOM[f["domain"]]}, 0x{f["tag"]:02X}, "{f["name"]}", {shape}, '
                    f'{str(f["optional"]).lower()}, [{comps}]),')
    return "\n".join(head + body + ["];", ""])


# ---- independent key encoder for fixtures (SEAM-03 §3.4.1-§3.4.2) ----
T, N, R = bytes([0x11] * 16), bytes([0x22] * 16), bytes([0x44] * 16)


def esc(b):
    return b.replace(b"\x00", b"\x00\xff") + b"\x00\x01"


def sample(comp):
    name, ty = comp.split(":")
    if ty == "id128":
        return bytes([0x5A] * 16)
    if ty == "u8":
        return b"\x01" if name.endswith("kind") or name == "kind" else b"\x07"
    if ty == "u16":
        return b"\x00\x02"
    if ty == "u32":
        return b"\x00\x00\x00\x03"
    if ty in ("u64", "inv_u64"):
        return (5).to_bytes(8, "big") if ty == "u64" else (~5 & (2**64 - 1)).to_bytes(8, "big")
    if ty == "esc":
        return esc(b"a/b\x00c")
    if ty == "digest":
        return b"\x01" + bytes([0xD1] * 32)
    if ty == "typed_value":
        return b"\x03" + (9).to_bytes(8, "big")
    raise ValueError(ty)


def header(dom):
    code = dict((d, c) for _, d, _, c in DOMAINS)[dom]
    if dom == "namespace":
        return bytes([0x01, code]) + T + N
    if dom == "administrative":
        return bytes([0x01, code, 0x01]) + T
    return bytes([0x01, code])


def h(b):
    return " ".join(f"{x:02X}" for x in b)


def valid_key(f):
    k = header(f["domain"]) + bytes([f["tag"]])
    if f["shape"] == "object-group":
        # a grouped ObjectVersion: bucket_id, esc(key), logical family 0x11, generation
        return k + sample("bucket_id:id128") + sample("key:esc") + b"\x11" + sample("generation:id128")
    for c in f["tuple"]:
        part = sample(c)
        if f["shape"] == "policy-stripe" and c.startswith("scope_kind"):
            part = b"\x02"  # Bucket kind: scope_id must be non-zero
        if f["shape"] == "quota-scope" and c.startswith("scope_kind"):
            part = b"\x02"  # a non-System scope: scope_id non-zero
        if f["shape"] == "budget-grant" and c.startswith("grant_kind"):
            part = b"\x02"  # kind 0x02: every scope ID present
        if f["shape"] == "backup-record" and c.startswith("kind"):
            part = b"\x01"  # a kind without the sub:u64 suffix
        if f["shape"] == "read-lease" and c.startswith("family"):
            part = b"\x10" + bytes([0x5A] * 16) + esc(b"a/b\x00c")  # the lease row of an ObjectHead
        k += part
    return k


def fixtures(fams):
    out = {}
    for f in fams:
        out[f"{f['domain']}-{f['tag']:02x}-{f['name']}.hex"] = (
            [f"{f['name']} ({f['domain']} 0x{f['tag']:02X}), tuple {', '.join(f['tuple']) or '(none)'}", "expect: ok"],
            valid_key(f))
    ns = header("namespace")
    neg = {
        "neg-unknown-namespace-tag.hex": ("namespace tag 0x33 is not registered", ns + b"\x33"),
        # S4.20 P1b-1: 0x15 is registered now; 0x10 (MeterDefinition) is still reserved, with no row
        "neg-billing-reserved-tag.hex": ("administrative 0x10 is reserved for SEAM-25", header("administrative") + b"\x10"),
        "neg-zero-bucket-id.hex": ("ObjectHead with an all-zero bucket_id", ns + b"\x10" + bytes(16) + esc(b"k")),
        "neg-policy-stripe-bucket-zero-scope.hex": ("PolicyStripe Bucket kind with a zero scope_id",
                                                     ns + b"\x05\x02" + bytes(16) + b"\x00\x01"),
        "neg-backup-checkpoint-without-sub.hex": ("BackupRecord kind 0x05 without its sub:u64 suffix",
                                                   ns + b"\xb0\x05" + bytes([0x5A] * 16)),
        "neg-trailing-byte.hex": ("ObjectHead with one trailing byte", ns + b"\x10" + bytes([0x5A] * 16) + esc(b"k") + b"\x99"),
        "neg-sid-too-long.hex": ("IdentityMapping SID row with a 69-byte SID", ns + b"\x07\xff" + esc(bytes([0x01] * 69))),
        "neg-object-group-head.hex": ("ObjectGroup carrying ObjectHead 0x10, which is never grouped",
                                      ns + b"\xe7" + bytes([0x5A] * 16) + esc(b"k") + b"\x10"),
        "neg-read-lease-unleased-family.hex": ("ReadLease row of ObjectVersionOrder 0x19, not a leased family",
                                               ns + b"\x1a\x19" + bytes([0x5A] * 16) + esc(b"k") + (~5 & (2**64 - 1)).to_bytes(8, "big")),
        "neg-read-lease-bad-remainder.hex": ("ReadLease row of an ObjectHead with an all-zero bucket_id",
                                             ns + b"\x1a\x10" + bytes(16) + esc(b"k")),
    }
    for name, (desc, key) in neg.items():
        out[name] = ([desc, "expect: MD_KEY_MALFORMED"], key)
    pos = {
        "pos-identity-mapping-sid-row.hex": ("IdentityMapping SID lookup row", ns + b"\x07\xff" + esc(bytes([0x01] * 28))),
        "pos-backup-checkpoint-with-sub.hex": ("BackupRecord kind 0x05 with sub:u64",
                                               ns + b"\xb0\x05" + bytes([0x5A] * 16) + (3).to_bytes(8, "big")),
        "pos-policy-stripe-namespace-zero-scope.hex": ("PolicyStripe Namespace kind with the zero scope_id",
                                                        ns + b"\x05\x01" + bytes(16) + b"\x00\x01"),
        "pos-object-group-release-row.hex": ("ObjectGroup version-level release row 0x81 (zero binding, gen 0)",
                                             ns + b"\xe7" + bytes([0x5A] * 16) + esc(b"k") + b"\x81" + bytes(16)
                                             + bytes(8) + bytes([0x5A] * 16)),
        "pos-staging-object-head.hex": ("ObjectHead in the NamespaceStaging domain 0x31",
                                        bytes([0x01, 0x31]) + T + N + R + b"\x10" + bytes([0x5A] * 16) + esc(b"k")),
        "pos-read-lease-release-row.hex": ("ReadLease row of the version release row (0x81, zero binding)",
                                           ns + b"\x1a\x81" + bytes(16) + bytes(8) + bytes([0x5A] * 16) + esc(b"k")
                                           + bytes([0x5B] * 16)),
        # S4.20 P1b-1: an IntervalUsage row of a meter with no bucket, charged to the anonymous principal (kind 2)
        "pos-interval-usage-zero-bucket-anonymous.hex": ("IntervalUsage with a zero bucket_id and a zero principal_id",
                                                         header("administrative") + b"\x16" + (5).to_bytes(8, "big")
                                                         + b"\x00\x02" + bytes([0x5A] * 16) + bytes(16) + b"\x02"
                                                         + bytes(16)),
        # S4.20 P2-2: the LevelCarry row of a level series with no bucket, charged to the anonymous principal
        "pos-level-carry-zero-bucket-anonymous.hex": ("LevelCarry with a zero bucket_id and a zero principal_id",
                                                      header("administrative") + b"\x18" + bytes([0x5A] * 16)
                                                      + bytes(16) + bytes(16) + b"\x00\x02"),
    }
    for name, (desc, key) in pos.items():
        out[name] = ([desc, "expect: ok"], key)
    return out


def render_fixture(meta, key):
    lines = [f"# {m}" for m in meta] + [h(key[i:i + 16]) for i in range(0, len(key), 16)]
    return "\n".join(lines) + "\n"


FAMILY_LINE = re.compile(r'^  \{ domain = "([a-z]+)", tag = 0x([0-9A-F]{2}), ')
SCHEMA_ITEM = re.compile(r"\{ id = 0x[0-9A-F]{4}[^}]*\}")


def family_lines(text):
    """`(domain, tag) -> line` for the TOML's family rows, and the other lines (the header without its version
    stamp, the reserved block)."""
    rows_, rest = {}, []
    for line in text.split("\n"):
        m = FAMILY_LINE.match(line)
        if m:
            rows_[(m.group(1), int(m.group(2), 16))] = line
        elif not line.startswith("# x-nv-stx-seam-version: "):
            rest.append(line)
    return rows_, rest


def split_schemas(line):
    head, _, tail = line.partition(", schemas = ")
    return head, SCHEMA_ITEM.findall(tail)


def check_lead(fams):
    """The order-free check (the document may lead the code; the daily docs PR lands seam text before or after the
    code). Red only when the committed registry disagrees with a row the document has, or has a row the document
    lacks: a family row must equal the render apart from its schemas, whose entries must all be in the document's
    list; a family fixture of a committed row must equal the render, every negative and positive fixture too; no
    other fixture may exist. Ignored: the Version stamp, document families with no committed row, document schemas
    with no committed entry. `tests/ct_md_registry.rs` checks the Rust table against the TOML."""
    want_rows, want_rest = family_lines(render_toml(fams))
    have_rows, have_rest = family_lines(open(TOML, encoding="utf-8").read())
    bad = []
    if have_rest != want_rest:
        bad.append("key-layout.v1.toml: header or reserved block")
    for k, line in have_rows.items():
        if k not in want_rows:
            bad.append(f"key-layout.v1.toml: {k[0]} 0x{k[1]:02X} is not in the document")
            continue
        (h1, s1), (h2, s2) = split_schemas(line), split_schemas(want_rows[k])
        if h1 != h2 or any(s not in s2 for s in s1):
            bad.append(f"key-layout.v1.toml: {k[0]} 0x{k[1]:02X} differs from the document")
    owner = {f"{f['domain']}-{f['tag']:02x}-{f['name']}.hex": (f["domain"], f["tag"]) for f in fams}
    want = {}
    for name, (meta, key) in fixtures(fams).items():
        if name in owner and owner[name] not in have_rows:
            continue  # a document family with no code yet
        want[name] = render_fixture(meta, key)
    have = set(os.listdir(FIX)) if os.path.isdir(FIX) else set()
    for name, text in want.items():
        if name not in have or open(os.path.join(FIX, name), encoding="utf-8").read() != text:
            bad.append(f"fixture {name} differs from the document")
    bad += [f"fixture {n} is not rendered from the document" for n in sorted(have - set(want))]
    bad += schema_id_dups()
    for b in bad:
        print("DIFFERS:", b)
    print("check-lead:", "FAIL" if bad else f"ok ({len(have_rows)} families and {len(want)} fixtures agree with the document)")
    return 1 if bad else 0


def main(mode):
    if mode == "--check-lead":
        return check_lead(rows(exact=False))
    fams = rows()
    want = {TOML: render_toml(fams), RUST: render_rust(fams)}
    for name, (meta, key) in fixtures(fams).items():
        want[os.path.join(FIX, name)] = render_fixture(meta, key)
    if mode == "--write":
        os.makedirs(FIX, exist_ok=True)
        for p, text in want.items():
            open(p, "w", encoding="utf-8").write(text)
        print(f"wrote {len(want)} files")
        return 0
    bad = [p for p, text in want.items() if not os.path.exists(p) or open(p, encoding="utf-8").read() != text]
    extra = sorted(set(os.listdir(FIX)) - {os.path.basename(p) for p in want if p.startswith(FIX)}) if os.path.isdir(FIX) else []
    for p in bad:
        print("DIFFERS:", os.path.relpath(p, ROOT))
    for p in extra:
        print("UNEXPECTED fixture:", p)
    dups = schema_id_dups()
    for d in dups:
        print("DIFFERS:", d)
    print("check:", "FAIL" if bad or extra or dups else f"ok ({len(want)} files match the document)")
    return 1 if bad or extra or dups else 0


if __name__ == "__main__":
    args = sys.argv[1:]
    if "--doc" in args:
        # a document other than the seam's (the check-lead tests' mutated copies)
        i = args.index("--doc")
        DOC = os.path.abspath(args[i + 1])
        del args[i:i + 2]
    sys.exit(main(args[0] if args else "--check"))
