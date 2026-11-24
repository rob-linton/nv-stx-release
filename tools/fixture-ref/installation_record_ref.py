#!/usr/bin/env python3
"""Independent reference for the SEAM-19 §3.17 / §3.20 `0x8032 InstallationRecord` host-journal payload
(payload_versions 1, 2 and 3; SEAM-19 owner ruling Q4, SEAM-16 owner ruling on key 6): golden vectors for crates/nv-stx-config
(`installation_record`). Written from the payload rules with dcbor_ref.py's hand-encoder (RFC 8949 §4.2.1), never from
the Rust codec.

Keys: 1 installation_id (bstr 16, a SEAM-02 InstallationId, never all-zero), 2 instance (tstr, one of the closed
hostable provider list cp-023, cp-020), 3 artifact (bstr 32), 4 generation (uint 1..2^53-1), 5 state (uint: 1 activating,
2 active, 3 failed, 4 removed, 5 revoked), 6 dep_code (tstr, a registered SEAM-20 code name of any domain, present iff
state 3), 7 floor (uint >= 1, present iff state 5). Every other key is refused.

payload_version 2 (S2.2 task 5b; the CDDL's rule "a new field is payload_version 2") is version 1's map plus key 8
desired (uint, exactly 2 = disabled, required in version 2). Key 5 state stays the effective state, 1..5 in both
versions (the PATCH records the desired state only; the effective one follows the provider unit). Desired enabled is
key 8 absent and always version 1, so every record has one encoding. The SEAM-19 owner pins the two exact-shape rules:
key 8 in a version-1 body (any value) is UnknownKey, and a version-2 body without key 8, or with key 8 = 1 (enabled),
is DesiredShape (a second encoding of a version-1 record; its own refusal class, SEAM-19 owner ruling), checked before
every field rule.
Key 8 with any other value but 2 is Rule. A version-1-only reader refuses every version-2 body as
UnknownPayloadVersion(2) before reading it (the Rust test runs the accept-v2 vectors so).

payload_version 3 (S2.2 task 5d-a, the installation DELETE; the shape pinned by the SEAM-19 owner's ruling) is the
removal record: version 1's keys plus key 20 removed_by (bstr 16, a public PrincipalId, never all-zero), 21 removal_key
(tstr, the Idempotency-Key as received: 16..128 bytes of [A-Za-z0-9._~-], refused outside the bound, never truncated),
22 release_files (uint, exactly 1: the release files are kept, their reclaim pending), 23 teardown (uint, 1 drain or
2 cancel) and 24 prior_state (uint, the state removed from: exactly 2 active, 3 failed or 5 revoked, the removable
states; never 1 activating or 4 removed), all five required, with key 5 = 4 (removed). Key 7 floor is kept exactly when
key 24 is 5 (the revoked record's floor, byte for byte). It carries no key 8: removed implies the desired state, which a
reader derives and never stores. Version 2's discipline: any one of keys 20, 21, 22, 23 or 24 in a version-1 or
version-2 body is UnknownKey; a version-3 body without one of them, whose key 5 is anything but 4, with key 8 (any
value), whose key 22 is anything but uint 1, whose key 23 is anything but uint 1 or 2 (0 included), whose key 24 is
anything but uint 2, 3 or 5, with key 7 while key 24 is not 5, or without key 7 while key 24 is 5, is RemovalShape,
checked right after the key table and before every field rule; a value rule of keys 7, 20 and 21 is Rule. Versions 1 and 2 are unchanged
(their state 4 still decodes). Older readers refuse every version-3 body as UnknownPayloadVersion(3): a reader of
versions 1..2 and a reader of version 1 only alike (the refuse-reader lines), so a journal holding any removal opens
ReadOnly on an older core.

payload_version 4 (the revoke writer; the shape the SEAM-16 owner proposed and the SEAM-19 owner ruled) is the revoked
record with its reason: version 1's keys plus key 25 reason (tstr, 1..256 bytes of UTF-8 with no Unicode Cc or Cf
character: the SEAM-16 V12 plain-text rule, decided here with Python's unicodedata, never a copied table), required,
with key 5 = 5 (revoked) and key 7 floor required. Version 3's discipline: key 25 in a version-1, version-2 or version-3
body is UnknownKey (the refuse-key-25 lines); a version-4 body whose key 5 is anything but 5, without key 7, without key
25, with key 8 (any value) or with any one of keys 20, 21, 22, 23 or 24 is RevokedShape, checked right after the key
table and before every field rule; a value rule of keys 7 and 25 is Rule. A version-1 revoked body (no reason) still
decodes (accept revoked-floor). Older readers refuse every version-4 body as UnknownPayloadVersion(4): readers of
versions 1..3, 1..2 and 1 alike (the refuse-reader-v4 lines).

payload_version 5 (S2.7 3e B1, a plugin package installed on a shipped node; nv-stx3's ruling, SEAM-19 co-owner,
15 November 2026) is a plugin installation's record: version 2's map except that key 2 is the tstr "plugin" (no hosted
instance) and key 5 is 6 installed (the release staged, never activated) or 3 failed (key 6 present exactly then);
key 8 is refused. A version-5 body whose key 2 is not the tstr "plugin", with key 8 (any value), or whose key 5 is 4 or 5
(a plugin's removal and revoke are versions 3 and 4) is VersionShape, checked right after the key table and before
every field rule; keys 20..25 are UnknownKey there. State 6 exists from this change on: a plugin record in state 1
(activating) or 2 (active), or a provider record in state 6, is PluginState in any version (a record rule, after the
field rules that read the bytes: the state-6 and state-6-in-v2 lines are PluginState now). Versions 3 and 4 also take key
2 "plugin": a plugin removal's key 24 is 6, 3 or 5 (installed, failed, revoked), a provider removal's stays 2, 3 or 5,
and either outside its set is RemovalShape. Versions 1 and 2 keep refusing "plugin" as an unknown instance (Rule). Older
readers refuse every version-5 body as UnknownPayloadVersion(5): readers of versions 1..4, 1..3, 1..2 and 1 alike (the
refuse-reader-v5 lines).

The registered names are read from the `name = "..."` rows of schemas/errors/*.v1.toml, and every code name this
script uses as accepted (or as the unregistered refusal) is asserted present (or absent) there.

Lines:
  accept <label> <state-code> <bytes>
  refuse <label> <class> <bytes>      class: Malformed (not nvstx-dcbor-v1), UnknownKey, Rule, PluginState,
                                      UnknownInstance
  refuse-version <label> <payload_version> <bytes>   refused as UnknownPayloadVersion (SEAM-19 §5)
  accept-v2 <label> <state-code> <bytes>    decoded as payload_version 2
  refuse-v2 <label> <class> <bytes>         refused as payload_version 2 (class: DesiredShape, UnknownKey, Rule)
  accept-v3 <label> <state-code> <bytes>    decoded as payload_version 3
  refuse-v3 <label> <class> <bytes>         refused as payload_version 3 (class: RemovalShape, UnknownKey, Rule)
  refuse-reader <label> <max> <bytes>       a payload_version 3 body refused as UnknownPayloadVersion(3) by a reader of
                                            versions 1..<max> (an older core)
  accept-v4 <label> <state-code> <bytes>    decoded as payload_version 4
  refuse-v4 <label> <class> <bytes>         refused as payload_version 4 (class: RevokedShape, UnknownKey, Rule)
  refuse-key-25 <label> <payload_version> <bytes>   a body with key 25 refused as UnknownKey under payload_version 1..3
  refuse-reader-v4 <label> <max> <bytes>    a payload_version 4 body refused as UnknownPayloadVersion(4) by a reader of
                                            versions 1..<max> (an older core)
  accept-v5 <label> <state-code> <bytes>    decoded as payload_version 5
  refuse-v5 <label> <class> <bytes>         refused as payload_version 5 (class: VersionShape, PluginState, UnknownKey,
                                            Rule)
  refuse-reader-v5 <label> <max> <bytes>    a payload_version 5 body refused as UnknownPayloadVersion(5) by a reader of
                                            versions 1..<max> (an older core)
<bytes> is parts joined by "+": a part is lowercase hex, or "<hh>*<n>" for n >= 64 copies of the byte hh.

Run: python3 -I tools/fixture-ref/installation_record_ref.py [--print | --check]
"""

import glob
import hashlib
import os
import re
import sys
import unicodedata

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from dcbor_ref import enc, head  # noqa: E402  (the independent RFC 8949 hand-encoder)

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
OUT = os.path.join(ROOT, "crates", "nv-stx-config", "tests", "vectors", "installation-record-v1.txt")

ACCEPTED_CODES = ["DEP_HELPER_REFUSED", "EXT_PACKAGE_REJECTED", "DEP_GENERATION_CONFLICT"]
UNREGISTERED_CODE = "DEP_NOT_A_REGISTERED_CODE"


def registered_names():
    names = set()
    for path in sorted(glob.glob(os.path.join(ROOT, "schemas", "errors", "*.v1.toml"))):
        with open(path) as f:
            for line in f:
                m = re.match(r'^name\s*=\s*"([^"]+)"\s*$', line)
                if m:
                    names.add(m.group(1))
    return names


NAMES = registered_names()
for _code in ACCEPTED_CODES:
    assert _code in NAMES, f"{_code} is not registered in schemas/errors/*.v1.toml"
assert UNREGISTERED_CODE not in NAMES, f"{UNREGISTERED_CODE} is registered; pick another unregistered name"
assert UNREGISTERED_CODE.lower() not in NAMES

IID = bytes(range(0x21, 0x31))
ART = hashlib.sha256(b"cp-020-release").digest()
MAX_GEN = (1 << 53) - 1

ACTIVATING, ACTIVE, FAILED, REMOVED, REVOKED, INSTALLED = 1, 2, 3, 4, 5, 6
PLUGIN = "plugin"  # key 2 of a plugin installation's record (payload_versions 3, 4 and 5 only)
ENABLED, DISABLED = 1, 2  # key 8, payload_version 2 only, and there only 2 (enabled is version 1, key 8 absent)
KEPT = 1  # key 22, payload_version 3 only: the release files are kept, their reclaim pending
DRAIN, CANCEL = 1, 2  # key 23, payload_version 3 only
BY = bytes(range(0x51, 0x61))  # key 20: a public PrincipalId
KEY = "ik_remove-install.0001~"  # key 21: an Idempotency-Key as received (23 bytes)
KEY_MIN = "ik_AZaz09._~-ik_"  # 16 bytes, every byte class of the alphabet
KEY_MAX = ("ik_AZaz09._~-" * 10)[:128]


def rec(state, upd=None):
    r = {1: IID, 2: "cp-020", 3: ART, 4: 2, 5: state}
    r.update(upd or {})
    return {k: v for k, v in r.items() if v is not None}


ACCEPT = [
    ("activating", ACTIVATING, rec(ACTIVATING)),
    ("active", ACTIVE, rec(ACTIVE)),
    ("failed-dep-helper-refused", FAILED, rec(FAILED, {6: "DEP_HELPER_REFUSED"})),
    ("failed-ext-package-rejected", FAILED, rec(FAILED, {6: "EXT_PACKAGE_REJECTED"})),
    ("failed-dep-generation-conflict", FAILED, rec(FAILED, {6: "DEP_GENERATION_CONFLICT"})),
    ("removed", REMOVED, rec(REMOVED)),
    ("revoked-floor", REVOKED, rec(REVOKED, {7: 2})),
    ("cp-023-generation-1", ACTIVE, rec(ACTIVE, {2: "cp-023", 4: 1})),
    ("generation-max", ACTIVE, rec(ACTIVE, {4: MAX_GEN})),
]

REFUSE_VALUES = [
    ("unknown-key-0", "UnknownKey", {**rec(ACTIVE), 0: 0}),
    ("unknown-key-8", "UnknownKey", {**rec(ACTIVE), 8: 0}),
    ("desired-disabled-in-v1", "UnknownKey", rec(ACTIVE, {8: DISABLED})),
    ("desired-enabled-in-v1", "UnknownKey", rec(ACTIVE, {8: ENABLED})),
    ("dep-code-on-activating", "Rule", rec(ACTIVATING, {6: "DEP_HELPER_REFUSED"})),
    ("dep-code-on-active", "Rule", rec(ACTIVE, {6: "DEP_HELPER_REFUSED"})),
    ("dep-code-on-removed", "Rule", rec(REMOVED, {6: "DEP_HELPER_REFUSED"})),
    ("dep-code-on-revoked", "Rule", rec(REVOKED, {6: "DEP_HELPER_REFUSED", 7: 2})),
    ("no-dep-code-on-failed", "Rule", rec(FAILED)),
    ("dep-code-unregistered", "Rule", rec(FAILED, {6: UNREGISTERED_CODE})),
    ("dep-code-lowercase", "Rule", rec(FAILED, {6: "dep_helper_refused"})),
    ("dep-code-as-uint", "Rule", rec(FAILED, {6: 26})),
    ("floor-on-activating", "Rule", rec(ACTIVATING, {7: 2})),
    ("floor-on-failed", "Rule", rec(FAILED, {6: "DEP_HELPER_REFUSED", 7: 2})),
    ("no-floor-on-revoked", "Rule", rec(REVOKED)),
    ("floor-0", "Rule", rec(REVOKED, {7: 0})),
    ("generation-0", "Rule", rec(ACTIVE, {4: 0})),
    ("generation-2-53", "Rule", rec(ACTIVE, {4: 1 << 53})),
    # field row 43r3: a well-formed record naming a provider in the instance grammar ^[a-z0-9][a-z0-9-]{0,31}$ outside
    # the compiled list (a newer core's) is UnknownInstance, its own class a reader may skip; with any other defect it
    # keeps that defect's class, and a name outside the grammar stays Rule
    ("instance-cp-099", "UnknownInstance", rec(ACTIVE, {2: "cp-099"})),
    ("instance-unknown-artifact-31-bytes", "Rule", rec(ACTIVE, {2: "cp-099", 3: ART[:31]})),
    ("instance-unknown-generation-0", "Rule", rec(ACTIVE, {2: "cp-099", 4: 0})),
    ("instance-unknown-installed", "PluginState", rec(INSTALLED, {2: "cp-099"})),
    ("instance-uppercase", "Rule", rec(ACTIVE, {2: "CP-099"})),
    ("instance-path", "Rule", rec(ACTIVE, {2: "../x"})),
    ("instance-as-bstr", "Rule", rec(ACTIVE, {2: b"cp-020"})),
    ("artifact-31-bytes", "Rule", rec(ACTIVE, {3: ART[:31]})),
    ("installation-id-15-bytes", "Rule", rec(ACTIVE, {1: IID[:15]})),
    ("installation-id-zero", "Rule", rec(ACTIVE, {1: bytes(16)})),  # SEAM-02 INV-DM-24
    ("state-0", "Rule", rec(0)),
    # state 6 (installed) exists since payload_version 5, and is a plugin record's only
    ("state-6", "PluginState", rec(INSTALLED)),
    ("provider-cp-023-installed", "PluginState", rec(INSTALLED, {2: "cp-023"})),
    ("state-7", "Rule", rec(7)),
    # versions 1 and 2 keep refusing "plugin" as an unknown instance, whatever the state
    ("instance-plugin-in-v1", "Rule", rec(INSTALLED, {2: PLUGIN})),
    ("instance-plugin-active-in-v1", "Rule", rec(ACTIVE, {2: PLUGIN})),
    ("missing-installation-id", "Rule", rec(ACTIVE, {1: None})),
    ("missing-instance", "Rule", rec(ACTIVE, {2: None})),
    ("missing-artifact", "Rule", rec(ACTIVE, {3: None})),
    ("missing-generation", "Rule", rec(ACTIVE, {4: None})),
    ("missing-state", "Rule", rec(ACTIVE, {5: None})),
    ("not-a-map", "Rule", [1, 2, 3]),
]

# payload_version 2: key 8 desired = 2 (disabled), required; the effective state any of 1..5 with its own key rules
ACCEPT_V2 = [
    ("disabled-active", ACTIVE, rec(ACTIVE, {8: DISABLED})),
    ("disabled-revoked", REVOKED, rec(REVOKED, {7: 2, 8: DISABLED})),
    ("disabled-failed", FAILED, rec(FAILED, {6: "DEP_HELPER_REFUSED", 8: DISABLED})),
    ("disabled-cp-023-generation-max", ACTIVE, rec(ACTIVE, {2: "cp-023", 4: MAX_GEN, 8: DISABLED})),
]

REFUSE_V2 = [
    # the owner's exact-shape rule: desired enabled is only ever version 1, so these are a second encoding
    # (DesiredShape), refused before the field rules (the third line also breaks the dep_code rule, which must not win)
    ("no-desired-in-v2", "DesiredShape", rec(ACTIVE)),
    ("desired-1-in-v2", "DesiredShape", rec(ACTIVE, {8: ENABLED})),
    ("no-desired-dep-code-on-active-v2", "DesiredShape", rec(ACTIVE, {6: "DEP_HELPER_REFUSED"})),
    ("desired-0-in-v2", "Rule", rec(ACTIVE, {8: 0})),
    ("desired-3-in-v2", "Rule", rec(ACTIVE, {8: 3})),
    ("desired-as-text", "Rule", rec(ACTIVE, {8: "disabled"})),
    ("state-6-in-v2", "PluginState", rec(INSTALLED, {8: DISABLED})),
    ("instance-plugin-in-v2", "Rule", rec(INSTALLED, {2: PLUGIN, 8: DISABLED})),
    ("dep-code-on-active-v2", "Rule", rec(ACTIVE, {6: "DEP_HELPER_REFUSED", 8: DISABLED})),
    ("no-floor-on-revoked-v2", "Rule", rec(REVOKED, {8: DISABLED})),
    ("unknown-key-9", "UnknownKey", {**rec(ACTIVE, {8: DISABLED}), 9: 0}),
]


FLOOR = 0x01020304  # key 7 of a revoked record, kept by its removal (a 4-byte uint argument, easy to find in the bytes)


def removal(upd=None, state=REMOVED):
    """A version-3 removal record: state 4 with keys 20..24 (teardown drain, removed from active), then `upd` (None
    removes a key)."""
    return rec(state, {20: BY, 21: KEY, 22: KEPT, 23: DRAIN, 24: ACTIVE, **(upd or {})})


# payload_version 3: the removal record
ACCEPT_V3 = [
    ("removed-drain", REMOVED, removal()),
    ("removed-cancel", REMOVED, removal({23: CANCEL})),
    ("removed-key-16-bytes", REMOVED, removal({21: KEY_MIN})),
    ("removed-key-128-bytes", REMOVED, removal({21: KEY_MAX})),
    ("removed-cp-023-generation-max", REMOVED, removal({2: "cp-023", 4: MAX_GEN})),
    ("removed-prior-failed", REMOVED, removal({24: FAILED})),
    ("removed-prior-revoked-floor", REMOVED, removal({7: FLOOR, 24: REVOKED})),
    # a plugin installation's removal: key 2 "plugin", key 24 one of 6, 3, 5
    ("plugin-removed-prior-installed", REMOVED, removal({2: PLUGIN, 4: 1, 24: INSTALLED})),
    ("plugin-removed-prior-failed", REMOVED, removal({2: PLUGIN, 4: 1, 24: FAILED})),
    ("plugin-removed-prior-revoked-floor", REMOVED, removal({2: PLUGIN, 4: 1, 7: FLOOR, 24: REVOKED})),
]

REFUSE_V3 = [
    # the exact shape: version 3 holds only a removal record, refused before any field rule (the last three lines also
    # break a field rule, which must not win)
    ("v1-active-body-in-v3", "RemovalShape", rec(ACTIVE)),
    ("v1-removed-body-in-v3", "RemovalShape", rec(REMOVED)),
    ("no-removed-by", "RemovalShape", removal({20: None})),
    ("no-removal-key", "RemovalShape", removal({21: None})),
    ("no-release-files", "RemovalShape", removal({22: None})),
    ("no-teardown", "RemovalShape", removal({23: None})),
    ("state-active-with-removal", "RemovalShape", removal(state=ACTIVE)),
    ("state-failed-with-removal", "RemovalShape", removal({6: "DEP_HELPER_REFUSED"}, state=FAILED)),
    ("state-revoked-with-removal", "RemovalShape", removal({7: 2}, state=REVOKED)),
    ("no-state-with-removal", "RemovalShape", removal({5: None})),
    ("state-text-with-removal", "RemovalShape", removal({5: "removed"})),
    ("no-teardown-removed-by-zero", "RemovalShape", removal({20: bytes(16), 23: None})),
    ("state-active-removal-key-short", "RemovalShape", removal({21: "short"}, state=ACTIVE)),
    ("no-release-files-dep-code", "RemovalShape", removal({6: "DEP_HELPER_REFUSED", 22: None})),
    # rule (a): version 3 carries no key 8 (removed implies the desired state), whatever its value
    ("desired-1-in-v3", "RemovalShape", removal({8: ENABLED})),
    ("desired-2-in-v3", "RemovalShape", removal({8: DISABLED})),
    ("desired-3-in-v3", "RemovalShape", removal({8: 3})),
    ("desired-2-removal-key-short", "RemovalShape", removal({8: DISABLED, 21: "short"})),
    # rule (c): key 22 is exactly 1 and key 23 exactly 1 or 2; any other value is the shape refusal
    ("release-files-0", "RemovalShape", removal({22: 0})),
    ("release-files-2", "RemovalShape", removal({22: 2})),
    ("release-files-as-text", "RemovalShape", removal({22: "kept"})),
    ("teardown-0", "RemovalShape", removal({23: 0})),
    ("teardown-3", "RemovalShape", removal({23: 3})),
    ("teardown-as-text", "RemovalShape", removal({23: "drain"})),
    ("release-files-2-removed-by-zero", "RemovalShape", removal({20: bytes(16), 22: 2})),
    ("teardown-0-generation-0", "RemovalShape", removal({4: 0, 23: 0})),
    # key 24 is required and one of the removable states (2, 3, 5); key 7 is there exactly when key 24 is revoked
    ("no-prior-state", "RemovalShape", removal({24: None})),
    ("prior-removed", "RemovalShape", removal({24: REMOVED})),
    ("prior-activating", "RemovalShape", removal({24: ACTIVATING})),
    ("prior-0", "RemovalShape", removal({24: 0})),
    ("prior-6", "RemovalShape", removal({24: 6})),
    ("prior-as-text", "RemovalShape", removal({24: "revoked"})),
    ("floor-with-prior-active", "RemovalShape", removal({7: FLOOR})),
    ("floor-with-prior-failed", "RemovalShape", removal({7: FLOOR, 24: FAILED})),
    ("prior-revoked-no-floor", "RemovalShape", removal({24: REVOKED})),
    ("prior-removed-generation-0", "RemovalShape", removal({4: 0, 24: REMOVED})),
    ("floor-0-with-prior-active", "RemovalShape", removal({7: 0})),
    # key 24's set follows key 2: a provider is never removed from installed, a plugin never from active or activating
    ("provider-cp-023-prior-installed", "RemovalShape", removal({2: "cp-023", 24: INSTALLED})),
    ("plugin-prior-active", "RemovalShape", removal({2: PLUGIN, 4: 1})),
    ("plugin-prior-activating", "RemovalShape", removal({2: PLUGIN, 4: 1, 24: ACTIVATING})),
    ("plugin-prior-removed", "RemovalShape", removal({2: PLUGIN, 4: 1, 24: REMOVED})),
    ("plugin-prior-installed-floor", "RemovalShape", removal({2: PLUGIN, 4: 1, 7: FLOOR, 24: INSTALLED})),
    # key 2 "plugin" as a bstr is no plugin: the provider set applies, then key 2's own rule
    ("plugin-instance-as-bstr-in-v3", "Rule", removal({2: PLUGIN.encode()})),
    # value rules of keys 20 and 21 and the other keys' rules
    ("removed-by-15-bytes", "Rule", removal({20: BY[:15]})),
    ("removed-by-zero", "Rule", removal({20: bytes(16)})),
    ("removed-by-as-text", "Rule", removal({20: "principal"})),
    ("removal-key-15-bytes", "Rule", removal({21: KEY_MIN[:15]})),
    ("removal-key-129-bytes", "Rule", removal({21: KEY_MAX + "x"})),
    ("removal-key-space", "Rule", removal({21: "ik_remove install.01"})),
    ("removal-key-as-bstr", "Rule", removal({21: KEY.encode()})),
    ("dep-code-on-removed-v3", "Rule", removal({6: "DEP_HELPER_REFUSED"})),
    ("floor-0-prior-revoked", "Rule", removal({7: 0, 24: REVOKED})),
    ("floor-as-text-prior-revoked", "Rule", removal({7: "floor", 24: REVOKED})),
    ("generation-0-v3", "Rule", removal({4: 0})),
    ("unknown-key-9-in-v3", "UnknownKey", {**removal(), 9: 0}),
    ("unknown-key-19-in-v3", "UnknownKey", {**removal(), 19: 0}),
    ("unknown-key-25-in-v3", "UnknownKey", {**removal(), 25: 0}),
]

# keys 20..23 are version 3's only: an older version refuses each one alone (rule (b)), with a valid version-3 value,
# and all four together, as an unknown key
REFUSE_REMOVAL_KEYS_V1 = [
    ("removed-by-in-v1", "UnknownKey", rec(REMOVED, {20: BY})),
    ("removal-key-in-v1", "UnknownKey", rec(REMOVED, {21: KEY})),
    ("release-files-in-v1", "UnknownKey", rec(REMOVED, {22: KEPT})),
    ("teardown-in-v1", "UnknownKey", rec(REMOVED, {23: DRAIN})),
    ("prior-state-in-v1", "UnknownKey", rec(REMOVED, {24: ACTIVE})),
    ("removal-in-v1", "UnknownKey", removal()),
]
REFUSE_REMOVAL_KEYS_V2 = [
    ("removed-by-in-v2", "UnknownKey", rec(ACTIVE, {8: DISABLED, 20: BY})),
    ("removal-key-in-v2", "UnknownKey", rec(ACTIVE, {8: DISABLED, 21: KEY})),
    ("release-files-in-v2", "UnknownKey", rec(ACTIVE, {8: DISABLED, 22: KEPT})),
    ("teardown-in-v2", "UnknownKey", rec(ACTIVE, {8: DISABLED, 23: DRAIN})),
    ("prior-state-in-v2", "UnknownKey", rec(ACTIVE, {8: DISABLED, 24: ACTIVE})),
    ("removal-in-v2", "UnknownKey", removal({8: DISABLED})),
]

# rule (d): an older core's reader refuses the version-3 removal record by its version, before reading a byte
REFUSE_READER = [
    ("removed-drain-on-a-v2-only-reader", 2, removal()),
    ("removed-drain-on-a-v1-only-reader", 1, removal()),
]


REASON = "credential leak in release 0.5.0"  # key 25: an operator's reason, as received
REASON_UTF8 = "révoqué : clé divulguée"  # multi-byte UTF-8, no Cc or Cf character
FLOOR4 = 6  # key 7 of a version-4 revoked record (the release's security_version 5 + 1)


def reason_ok(s):
    """Key 25's rule, from the text: 1..256 bytes of UTF-8 and no character of Unicode category Cc or Cf."""
    return 1 <= len(s.encode()) <= 256 and not any(unicodedata.category(c) in ("Cc", "Cf") for c in s)


def revoked4(upd=None, state=REVOKED):
    """A version-4 revoked record: state 5 with key 7 and key 25, then `upd` (None removes a key)."""
    return rec(state, {7: FLOOR4, 25: REASON, **(upd or {})})


# payload_version 4: the revoked record with its reason
ACCEPT_V4 = [
    ("revoked-reason", REVOKED, revoked4()),
    ("revoked-reason-1-byte", REVOKED, revoked4({25: "x"})),
    ("revoked-reason-256-bytes", REVOKED, revoked4({25: "r" * 256})),
    ("revoked-reason-utf8", REVOKED, revoked4({25: REASON_UTF8})),
    ("revoked-reason-cp-023-generation-max", REVOKED, revoked4({2: "cp-023", 4: MAX_GEN, 7: FLOOR})),
    # a plugin installation's revoke: key 2 "plugin"
    ("plugin-revoked-reason", REVOKED, revoked4({2: PLUGIN, 4: 1})),
]

# reasons the value rule refuses: (label, text); each is checked against reason_ok below
BAD_REASONS = [
    ("reason-empty", ""),
    ("reason-257-bytes", "r" * 257),
    ("reason-255-bytes-and-a-2-byte-char", "r" * 255 + "é"),
    ("reason-nul", "a\x00b"),
    ("reason-newline", "line\nbreak"),
    ("reason-tab", "a\tb"),
    ("reason-del", "a\x7fb"),
    ("reason-c1-nel", "a\x85b"),
    # the Cf characters are built from their code points: a literal would hide them in the source
    ("reason-rlo-u202e", "abc" + chr(0x202E) + "def"),
    ("reason-zero-width-space", "a" + chr(0x200B) + "b"),
    ("reason-bom", chr(0xFEFF) + "reason"),
    ("reason-soft-hyphen", "re" + chr(0x00AD) + "ason"),
    ("reason-arabic-number-sign", chr(0x0600) + " reason"),
    ("reason-tag-character", "reason\U000e0041"),
]
for _label, _text in BAD_REASONS:
    assert not reason_ok(_text), _label
for _label, _code, _value in ACCEPT_V4:
    assert reason_ok(_value[25]), _label

REFUSE_V4 = [
    # the exact shape: version 4 holds only a revoked record with its floor and reason, refused before any field rule
    # (the order pins also break a field rule, which must not win)
    ("v1-revoked-body-in-v4", "RevokedShape", rec(REVOKED, {7: 2})),
    ("no-reason", "RevokedShape", revoked4({25: None})),
    ("no-floor-v4", "RevokedShape", revoked4({7: None})),
    ("state-active-with-reason", "RevokedShape", revoked4(state=ACTIVE)),
    ("state-removed-with-reason", "RevokedShape", revoked4(state=REMOVED)),
    ("state-failed-with-reason", "RevokedShape", revoked4({6: "DEP_HELPER_REFUSED"}, state=FAILED)),
    ("state-activating-with-reason", "RevokedShape", revoked4(state=ACTIVATING)),
    ("plugin-state-installed-with-reason", "RevokedShape", revoked4({2: PLUGIN, 4: 1}, state=INSTALLED)),
    ("no-state-with-reason", "RevokedShape", revoked4({5: None})),
    ("state-text-with-reason", "RevokedShape", revoked4({5: "revoked"})),
    ("desired-1-in-v4", "RevokedShape", revoked4({8: ENABLED})),
    ("desired-2-in-v4", "RevokedShape", revoked4({8: DISABLED})),
    ("desired-3-in-v4", "RevokedShape", revoked4({8: 3})),
    ("removed-by-in-v4", "RevokedShape", revoked4({20: BY})),
    ("removal-key-in-v4", "RevokedShape", revoked4({21: KEY})),
    ("release-files-in-v4", "RevokedShape", revoked4({22: KEPT})),
    ("teardown-in-v4", "RevokedShape", revoked4({23: DRAIN})),
    ("prior-state-in-v4", "RevokedShape", revoked4({24: ACTIVE})),
    ("removal-in-v4", "RevokedShape", revoked4({20: BY, 21: KEY, 22: KEPT, 23: DRAIN, 24: REVOKED})),
    ("no-reason-floor-0", "RevokedShape", revoked4({7: 0, 25: None})),
    ("desired-2-reason-empty", "RevokedShape", revoked4({8: DISABLED, 25: ""})),
    ("no-floor-reason-as-uint", "RevokedShape", revoked4({7: None, 25: 7})),
    # value rules of keys 7 and 25, and the other keys' rules
    ("floor-0-v4", "Rule", revoked4({7: 0})),
    ("floor-as-text-v4", "Rule", revoked4({7: "six"})),
    ("reason-as-bstr", "Rule", revoked4({25: REASON.encode()})),
    ("reason-as-uint", "Rule", revoked4({25: 7})),
    *[(label, "Rule", revoked4({25: text})) for label, text in BAD_REASONS],
    ("dep-code-on-revoked-v4", "Rule", revoked4({6: "DEP_HELPER_REFUSED"})),
    ("generation-0-v4", "Rule", revoked4({4: 0})),
    ("installation-id-zero-v4", "Rule", revoked4({1: bytes(16)})),
    ("unknown-key-9-in-v4", "UnknownKey", {**revoked4(), 9: 0}),
    ("unknown-key-19-in-v4", "UnknownKey", {**revoked4(), 19: 0}),
    ("unknown-key-26-in-v4", "UnknownKey", {**revoked4(), 26: 0}),
]

# key 25 is version 4's only: an older version refuses it as an unknown key, with a valid version-4 value
REFUSE_KEY_25 = [
    ("reason-in-v1", 1, rec(REVOKED, {7: 2, 25: REASON})),
    ("reason-in-v2", 2, rec(REVOKED, {7: 2, 8: DISABLED, 25: REASON})),
    ("reason-in-v3", 3, removal({7: FLOOR, 24: REVOKED, 25: REASON})),
]

# an older core's reader refuses the version-4 revoked record by its version, before reading a byte
REFUSE_READER_V4 = [
    ("revoked-reason-on-a-v3-only-reader", 3, revoked4()),
    ("revoked-reason-on-a-v2-only-reader", 2, revoked4()),
    ("revoked-reason-on-a-v1-only-reader", 1, revoked4()),
]


def plugin(state=INSTALLED, upd=None):
    """A version-5 plugin installation record: key 2 "plugin", generation 1, then `upd` (None removes a key)."""
    return rec(state, {2: PLUGIN, 4: 1, **(upd or {})})


# payload_version 5: a plugin installation's installed or failed record
ACCEPT_V5 = [
    ("plugin-installed", INSTALLED, plugin()),
    ("plugin-failed-dep-helper-refused", FAILED, plugin(FAILED, {6: "DEP_HELPER_REFUSED"})),
    ("plugin-failed-ext-package-rejected", FAILED, plugin(FAILED, {6: "EXT_PACKAGE_REJECTED"})),
    ("plugin-installed-generation-max", INSTALLED, plugin(INSTALLED, {4: MAX_GEN})),
]

REFUSE_V5 = [
    # the exact shape: key 2 the tstr "plugin", no key 8, key 5 not 4 or 5, refused before any field rule (the order
    # pins also break a field rule or the plugin-state rule, which must not win)
    ("v1-active-body-in-v5", "VersionShape", rec(ACTIVE)),
    ("cp-023-installed-in-v5", "VersionShape", plugin(INSTALLED, {2: "cp-023"})),
    ("cp-020-failed-in-v5", "VersionShape", plugin(FAILED, {2: "cp-020", 6: "DEP_HELPER_REFUSED"})),
    ("no-instance-in-v5", "VersionShape", plugin(INSTALLED, {2: None})),
    ("instance-as-bstr-in-v5", "VersionShape", plugin(INSTALLED, {2: PLUGIN.encode()})),
    ("instance-plugin-uppercase-in-v5", "VersionShape", plugin(INSTALLED, {2: "Plugin"})),
    ("desired-0-in-v5", "VersionShape", plugin(INSTALLED, {8: 0})),
    ("desired-1-in-v5", "VersionShape", plugin(INSTALLED, {8: ENABLED})),
    ("desired-2-in-v5", "VersionShape", plugin(INSTALLED, {8: DISABLED})),
    ("state-removed-in-v5", "VersionShape", plugin(REMOVED)),
    ("state-revoked-in-v5", "VersionShape", plugin(REVOKED, {7: 2})),
    ("desired-2-plugin-active", "VersionShape", plugin(ACTIVE, {8: DISABLED})),
    ("cp-023-active-in-v5", "VersionShape", plugin(ACTIVE, {2: "cp-023"})),
    # a plugin record is never activating or active (the rule runs after the bytes read, before the other record rules)
    ("plugin-active", "PluginState", plugin(ACTIVE)),
    ("plugin-activating", "PluginState", plugin(ACTIVATING)),
    ("plugin-active-generation-0", "PluginState", plugin(ACTIVE, {4: 0})),
    # the other keys' rules
    ("plugin-installed-dep-code", "Rule", plugin(INSTALLED, {6: "DEP_HELPER_REFUSED"})),
    ("plugin-failed-no-dep-code", "Rule", plugin(FAILED)),
    ("plugin-failed-dep-code-unregistered", "Rule", plugin(FAILED, {6: UNREGISTERED_CODE})),
    ("plugin-installed-floor", "Rule", plugin(INSTALLED, {7: 2})),
    ("plugin-state-0", "Rule", plugin(0)),
    ("plugin-state-7", "Rule", plugin(7)),
    ("plugin-generation-0", "Rule", plugin(INSTALLED, {4: 0})),
    ("plugin-generation-2-53", "Rule", plugin(INSTALLED, {4: 1 << 53})),
    ("plugin-installation-id-zero", "Rule", plugin(INSTALLED, {1: bytes(16)})),
    ("plugin-artifact-31-bytes", "Rule", plugin(INSTALLED, {3: ART[:31]})),
    ("plugin-missing-state", "Rule", plugin(INSTALLED, {5: None})),
    # keys 20..25 are versions 3's and 4's only
    ("removed-by-in-v5", "UnknownKey", plugin(INSTALLED, {20: BY})),
    ("prior-state-in-v5", "UnknownKey", plugin(INSTALLED, {24: INSTALLED})),
    ("reason-in-v5", "UnknownKey", plugin(INSTALLED, {25: REASON})),
    ("unknown-key-9-in-v5", "UnknownKey", {**plugin(), 9: 0}),
]

# an older core's reader refuses the version-5 plugin record by its version, before reading a byte
REFUSE_READER_V5 = [
    ("plugin-installed-on-a-v4-only-reader", 4, plugin()),
    ("plugin-installed-on-a-v3-only-reader", 3, plugin()),
    ("plugin-installed-on-a-v2-only-reader", 2, plugin()),
    ("plugin-installed-on-a-v1-only-reader", 1, plugin()),
]


def noncanonical():
    good = enc(rec(ACTIVE))
    out = []
    # keys out of order: swap the first two entries of the top-level map (key 1 and key 2)
    k1 = enc(1) + enc(IID)
    k2 = enc(2) + enc("cp-020")
    assert good[1:1 + len(k1) + len(k2)] == k1 + k2
    out.append(("keys-out-of-order", "Malformed", good[:1] + k2 + k1 + good[1 + len(k1) + len(k2):]))
    # a non-shortest head: key 4's value 2 written as a one-byte-argument head (0x18 0x02)
    i = good.index(enc(4) + enc(2))
    out.append(("non-shortest-head", "Malformed", good[:i] + enc(4) + bytes([0x18, 0x02]) + good[i + 2:]))
    # an indefinite-length top-level map
    out.append(("indefinite-map", "Malformed", bytes([0xBF]) + good[1:] + bytes([0xFF])))
    out.append(("trailing-byte", "Malformed", good + b"\x00"))
    # key 5 appended a second time, with the map head counting six entries
    assert good[0] == 0xA5
    out.append(("duplicate-key", "Malformed", head(5, 6) + good[1:] + enc(5) + enc(ACTIVE)))
    return out


RUN = 64


def packed(raw: bytes) -> str:
    """Hex with every run of at least RUN equal bytes written as "<hh>*<n>"."""
    parts, plain, i = [], bytearray(), 0
    while i < len(raw):
        j = i
        while j < len(raw) and raw[j] == raw[i]:
            j += 1
        if j - i >= RUN:
            if plain:
                parts.append(plain.hex())
                plain = bytearray()
            parts.append(f"{raw[i]:02x}*{j - i}")
        else:
            plain += raw[i:j]
        i = j
    if plain:
        parts.append(plain.hex())
    return "+".join(parts)


def render() -> str:
    lines = [
        "# SEAM-19 §3.17/§3.20 0x8032 InstallationRecord payload v1, v2, v3, v4 and v5: generated by "
        "tools/fixture-ref/installation_record_ref.py"
    ]
    for label, code, value in ACCEPT:
        lines.append(f"accept {label} {code} {packed(enc(value))}")
    for label, cls, value in REFUSE_VALUES + REFUSE_REMOVAL_KEYS_V1:
        lines.append(f"refuse {label} {cls} {packed(enc(value))}")
    for label, cls, raw in noncanonical():
        lines.append(f"refuse {label} {cls} {packed(raw)}")
    # A valid v1 body under any payload_version but 1..6 is refused by type, before its bytes are read (§5). Version 6
    # (EX-D0-04 configure: version 5's plugin record plus keys 26-28) is a known version, so the unknown one is 7.
    for version in (0, 7):
        lines.append(f"refuse-version payload-version-{version} {version} {packed(enc(rec(ACTIVE)))}")
    for label, code, value in ACCEPT_V2:
        lines.append(f"accept-v2 {label} {code} {packed(enc(value))}")
    for label, cls, value in REFUSE_V2 + REFUSE_REMOVAL_KEYS_V2:
        lines.append(f"refuse-v2 {label} {cls} {packed(enc(value))}")
    for label, code, value in ACCEPT_V3:
        lines.append(f"accept-v3 {label} {code} {packed(enc(value))}")
    for label, cls, value in REFUSE_V3:
        lines.append(f"refuse-v3 {label} {cls} {packed(enc(value))}")
    for label, max_version, value in REFUSE_READER:
        lines.append(f"refuse-reader {label} {max_version} {packed(enc(value))}")
    for label, code, value in ACCEPT_V4:
        lines.append(f"accept-v4 {label} {code} {packed(enc(value))}")
    for label, cls, value in REFUSE_V4:
        lines.append(f"refuse-v4 {label} {cls} {packed(enc(value))}")
    for label, version, value in REFUSE_KEY_25:
        lines.append(f"refuse-key-25 {label} {version} {packed(enc(value))}")
    for label, max_version, value in REFUSE_READER_V4:
        lines.append(f"refuse-reader-v4 {label} {max_version} {packed(enc(value))}")
    for label, code, value in ACCEPT_V5:
        lines.append(f"accept-v5 {label} {code} {packed(enc(value))}")
    for label, cls, value in REFUSE_V5:
        lines.append(f"refuse-v5 {label} {cls} {packed(enc(value))}")
    for label, max_version, value in REFUSE_READER_V5:
        lines.append(f"refuse-reader-v5 {label} {max_version} {packed(enc(value))}")
    return "\n".join(lines) + "\n"


def main() -> int:
    text = render()
    if "--print" in sys.argv:
        sys.stdout.write(text)
        return 0
    if "--check" in sys.argv:
        ok = os.path.exists(OUT) and open(OUT).read() == text
        print("installation-record vectors up to date" if ok else f"installation-record vectors differ from {OUT}")
        return 0 if ok else 1
    sys.stdout.write(text)
    return 0


if __name__ == "__main__":
    sys.exit(main())
