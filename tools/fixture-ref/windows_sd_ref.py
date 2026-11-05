#!/usr/bin/env python3
"""Independent reference for SEAM-14 0.23 CT-AUZ-22 and CT-AUZ-23's binary half (§3.14 "Binary form (0.23)" and
"Access check details (0.23)"). Written from the seam text and from two open-source structure definitions, not
from the Rust code.

Two packers write every accepted descriptor, and --check requires their bytes to be identical:
  * `pack`, transcribed from impacket 0.12.0 `impacket/ldap/ldaptypes.py`
    (https://raw.githubusercontent.com/fortra/impacket/impacket_0_12_0/impacket/ldap/ldaptypes.py, sha256
    ec4e82fa6ffb634fa586e87b5a96c99aca50289893a48da63c7253a0e6d51c7e, retrieved 5 November 2026):
    SR_SECURITY_DESCRIPTOR = Revision B, Sbz1 B, Control <H, OffsetOwner <L, OffsetGroup <L, OffsetSacl <L,
    OffsetDacl <L, written as Sacl, Dacl, OwnerSid, GroupSid (getData); ACL = AclRevision B, Sbz1 B, AclSize <H,
    AceCount <H, Sbz2 <H; ACE = AceType B, AceFlags B, AceSize <H, then Mask <L and the SID; LDAP_SID = Revision B,
    SubAuthorityCount B, IdentifierAuthority 6 bytes, SubAuthority <L each.
  * `kernel_layout_pack`, transcribed from Linux v6.8 `fs/smb/client/cifsacl.h`
    (https://raw.githubusercontent.com/torvalds/linux/v6.8/fs/smb/client/cifsacl.h, sha256
    bb30dbfdacbaab02b38912802cbd0ccb1a88653331b5aaf649365f73e6dcf9ed, retrieved 5 November 2026):
    struct cifs_ntsd { __le16 revision; __le16 type; __le32 osidoffset, gsidoffset, sacloffset, dacloffset; },
    struct cifs_acl { __le16 revision; __le16 size; __le32 num_aces; }, struct cifs_ace { __u8 type; __u8 flags;
    __le16 size; __le32 access_req; struct cifs_sid sid; }, struct cifs_sid { __u8 revision; __u8 num_subauth;
    __u8 authority[6]; __le32 sub_auth[]; }.
  The two sources name and group the fields differently (le16 `revision` = Revision + Sbz1; le32 `num_aces` =
  AceCount + Sbz2), so a transcription error in either shows up as a byte difference.

The access expectations come from this file's own walk over the descriptor specs (never from parsing the bytes),
written from the 0.23 text. It proves the Rust equals the 0.23 text, not that the text equals Windows (DEV-3 §9
Q10). Neither source file is committed; both were read as data only.

Run: python3 -I tools/fixture-ref/windows_sd_ref.py [--print | --check]
"""

import os
import struct
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
OUT_SD = os.path.join(HERE, "..", "..", "crates", "nv-stx-auth", "tests", "vectors", "windows-sd-v1.txt")
OUT_ACCESS = os.path.join(HERE, "..", "..", "providers", "cp-018-authz", "tests", "vectors", "windows-access-v1.txt")

# §3.14 support matrix
ALLOWED, DENIED, AUDIT = 0x00, 0x01, 0x02
OI, CI, NP, IO, INH, SA, FA = 0x01, 0x02, 0x04, 0x08, 0x10, 0x40, 0x80
DACL_PRESENT, SACL_PRESENT = 0x0004, 0x0010
DACL_AUTO_INHERITED, SACL_AUTO_INHERITED = 0x0400, 0x0800
DACL_PROTECTED, SACL_PROTECTED, SELF_RELATIVE = 0x1000, 0x2000, 0x8000
READ_DATA, WRITE_DATA, APPEND_DATA, READ_EA, WRITE_EA, TRAVERSE = 0x1, 0x2, 0x4, 0x8, 0x10, 0x20
DELETE_CHILD, READ_ATTRIBUTES, WRITE_ATTRIBUTES = 0x40, 0x80, 0x100
DELETE, READ_CONTROL, WRITE_DAC, WRITE_OWNER, SYNCHRONIZE = 0x10000, 0x20000, 0x40000, 0x80000, 0x100000
ACCESS_SYSTEM_SECURITY, MAXIMUM_ALLOWED = 0x01000000, 0x02000000
GENERIC_ALL, GENERIC_EXECUTE, GENERIC_WRITE, GENERIC_READ = 0x10000000, 0x20000000, 0x40000000, 0x80000000
FILE_ALL = 0x1F01FF
MAPPING = {GENERIC_READ: 0x120089, GENERIC_WRITE: 0x120116, GENERIC_EXECUTE: 0x1200A0, GENERIC_ALL: FILE_ALL}


# ---- SIDs: (authority as 6 bytes, [sub-authorities]) ----

def sid(auth, *subs):
    return (bytes([0, 0, 0, 0, 0, auth]), list(subs))


EVERYONE = sid(1, 0)
CREATOR_OWNER = sid(3, 0)
CREATOR_GROUP = sid(3, 1)
OWNER_RIGHTS = sid(3, 4)
AUTH_USERS = sid(5, 11)
U = sid(5, 21, 111, 222, 333, 1001)   # the caller
G = sid(5, 21, 111, 222, 333, 1002)   # the caller's group
O = sid(5, 21, 111, 222, 333, 1003)   # someone else
ADMINS = sid(5, 32, 544)
MAX_SUBS = sid(5, *range(1, 16))      # 15 sub-authorities
NO_SUBS = sid(5)                      # S-1-5, zero sub-authorities


# ---- the impacket-layout packer (main writer) ----

def pack_sid(s, revision=1, count=None):
    auth, subs = s
    n = len(subs) if count is None else count
    return struct.pack("<BB", revision, n) + auth + b"".join(struct.pack("<L", x) for x in subs)


def pack_ace(ace):
    t, flags, mask, s = ace
    body = struct.pack("<L", mask) + pack_sid(s)
    return struct.pack("<BBH", t, flags, 4 + len(body)) + body


def pack_acl(aces, revision=2):
    data = b"".join(pack_ace(a) for a in aces)
    return struct.pack("<BBHHH", revision, 0, 8 + len(data), len(aces), 0) + data


def pack(control, owner=None, group=None, sacl=None, dacl=None):
    """Header, then SACL, DACL, owner, group (impacket getData's order)."""
    parts = []
    offs = {"o": 0, "g": 0, "s": 0, "d": 0}
    cursor = 20
    for key, blob in (("s", None if sacl is None else pack_acl(sacl)), ("d", None if dacl is None else pack_acl(dacl)),
                      ("o", None if owner is None else pack_sid(owner)), ("g", None if group is None else pack_sid(group))):
        if blob is not None:
            offs[key] = cursor
            parts.append(blob)
            cursor += len(blob)
    head = struct.pack("<BBHLLLL", 1, 0, control, offs["o"], offs["g"], offs["s"], offs["d"])
    return head + b"".join(parts)


# ---- the kernel-layout packer (layout witness) ----

def kernel_sid(s):
    auth, subs = s
    return struct.pack("<BB", 1, len(subs)) + bytes(auth) + struct.pack("<%dI" % len(subs), *subs)


def kernel_acl(aces):
    out = b""
    for t, flags, mask, s in aces:
        sb = kernel_sid(s)
        out += struct.pack("<BBHI", t, flags, 8 + len(sb), mask) + sb
    return struct.pack("<HHI", 2 | (0 << 8), 8 + len(out), len(aces) | (0 << 16)) + out


def kernel_layout_pack(control, owner=None, group=None, sacl=None, dacl=None):
    blobs = [("sacl", sacl is not None and kernel_acl(sacl)), ("dacl", dacl is not None and kernel_acl(dacl)),
             ("osid", owner is not None and kernel_sid(owner)), ("gsid", group is not None and kernel_sid(group))]
    off = {}
    body = b""
    for name, blob in blobs:
        if blob:
            off[name] = 20 + len(body)
            body += blob
        else:
            off[name] = 0
    return struct.pack("<HHIIII", 1 | (0 << 8), control, off["osid"], off["gsid"], off["sacl"], off["dacl"]) + body


# ---- descriptor specs ----

class Spec:
    def __init__(self, control, owner=None, group=None, sacl=None, dacl=None):
        self.control, self.owner, self.group, self.sacl, self.dacl = control, owner, group, sacl, dacl

    def bytes(self):
        return pack(self.control, self.owner, self.group, self.sacl, self.dacl)

    def witness(self):
        return kernel_layout_pack(self.control, self.owner, self.group, self.sacl, self.dacl)


SR = SELF_RELATIVE
SR_D = SR | DACL_PRESENT


def fields(spec, null_by_flag=False):
    """The decoded-field string the Rust test rebuilds from its parse: control, owner, group, sacl, dacl."""
    def s(x):
        return "-" if x is None else pack_sid(x).hex()

    def acl(a):
        if a is None:
            return "null"
        return "[" + ";".join("%02x:%02x:%08x:%s" % (t, f, m, pack_sid(x).hex()) for t, f, m, x in a) + "]"
    return "control=%04x owner=%s group=%s sacl=%s dacl=%s" % (spec.control, s(spec.owner), s(spec.group),
                                                              acl(spec.sacl), acl(spec.dacl))


ACCEPT = [
    ("owner-group-dacl", Spec(SR_D, U, G, None, [(ALLOWED, 0, 0x120089, EVERYONE), (DENIED, 0, WRITE_DATA, O)])),
    ("null-dacl-present-offset-0", Spec(SR_D, U, G, None, None)),
    ("null-dacl-flag-clear", Spec(SR, U, G, None, None)),
    ("empty-dacl", Spec(SR_D, U, G, None, [])),
    ("sacl-and-dacl", Spec(SR_D | SACL_PRESENT | DACL_PROTECTED | DACL_AUTO_INHERITED | SACL_AUTO_INHERITED,
                           U, G, [(AUDIT, SA | FA, DELETE, U)], [(ALLOWED, 0, FILE_ALL, U)])),
    ("no-owner-no-group-inherit-flags", Spec(SR_D, None, None, None, [
        (ALLOWED, OI | CI, READ_DATA, U), (ALLOWED, OI | CI | IO, WRITE_DATA, CREATOR_OWNER),
        (DENIED, INH | NP, DELETE, G)])),
    ("sid-15-subs", Spec(SR_D, MAX_SUBS, ADMINS, None, [(ALLOWED, 0, READ_CONTROL, MAX_SUBS)])),
    ("sid-0-subs", Spec(SR_D, NO_SUBS, None, None, [(ALLOWED, 0, READ_DATA, NO_SUBS)])),
    ("null-sacl-present-offset-0", Spec(SR_D | SACL_PRESENT | SACL_PROTECTED, U, None, None, [])),
    ("generic-bits-stored", Spec(SR_D, U, G, None, [(ALLOWED, 0, GENERIC_READ | GENERIC_EXECUTE, U)])),
]


def owner_first(spec):
    """The same parts in the order header, owner, group, DACL (no SACL): another accepted layout."""
    o, g, d = pack_sid(spec.owner), pack_sid(spec.group), pack_acl(spec.dacl)
    head = struct.pack("<BBHLLLL", 1, 0, spec.control, 20, 20 + len(o), 0, 20 + len(o) + len(g))
    return head + o + g + d


def patch(b, at, fmt, value):
    b = bytearray(b)
    struct.pack_into(fmt, b, at, value)
    return bytes(b)


def reject_vectors():
    base = Spec(SR_D, U, G, None, [(ALLOWED, 0, READ_DATA, U)])
    good = base.bytes()
    dacl_at = struct.unpack_from("<L", good, 16)[0]
    owner_at = struct.unpack_from("<L", good, 4)[0]
    group_at = struct.unpack_from("<L", good, 8)[0]
    v = []
    v.append(("truncated-header", good[:10], "Truncated"))
    v.append(("too-large", good + bytes(65537 - len(good)), "TooLarge"))
    v.append(("revision-2", patch(good, 0, "<B", 2), "Revision"))
    v.append(("sbz1", patch(good, 1, "<B", 1), "Sbz1"))
    v.append(("not-self-relative", patch(good, 2, "<H", DACL_PRESENT), "NotSelfRelative"))
    for bit in (0x0001, 0x0002, 0x0008, 0x0020, 0x0040, 0x0080, 0x0100, 0x0200, 0x4000):
        v.append(("control-bit-%04x" % bit, patch(good, 2, "<H", SR_D | bit), "ControlBits"))
    v.append(("dacl-offset-without-present", patch(good, 2, "<H", SR), "PresentFlag"))
    v.append(("dacl-protected-without-present", Spec(SR | DACL_PROTECTED, U, G).bytes(), "FlagWithoutPresent"))
    v.append(("dacl-auto-inherited-without-present", Spec(SR | DACL_AUTO_INHERITED, U, G).bytes(),
              "FlagWithoutPresent"))
    v.append(("sacl-protected-without-present", Spec(SR_D | SACL_PROTECTED, U, G, None, []).bytes(),
              "FlagWithoutPresent"))
    v.append(("sacl-auto-inherited-without-present", Spec(SR_D | SACL_AUTO_INHERITED, U, G, None, []).bytes(),
              "FlagWithoutPresent"))
    sacl_spec = Spec(SR_D | SACL_PRESENT, U, None, [(AUDIT, SA, DELETE, U)], [])
    v.append(("sacl-offset-without-present", patch(sacl_spec.bytes(), 2, "<H", SR_D), "PresentFlag"))
    v.append(("offset-inside-header", patch(good, 4, "<L", 8), "OutOfBounds"))
    v.append(("offset-past-end", patch(good, 8, "<L", len(good) + 8), "OutOfBounds"))
    # owner moved 2 bytes on, with 2 bytes of padding before it: misaligned (checked before the layout)
    mis = bytearray(good[:owner_at]) + b"\0\0" + good[owner_at:]
    struct.pack_into("<L", mis, 4, owner_at + 2)
    struct.pack_into("<L", mis, 8, group_at + 2)
    v.append(("misaligned-owner", bytes(mis), "Misaligned"))
    v.append(("overlap-owner-group", patch(good, 8, "<L", owner_at)[:group_at], "Overlap"))
    gap = bytearray(good[:group_at]) + bytes(4) + good[group_at:]
    struct.pack_into("<L", gap, 8, group_at + 4)
    v.append(("gap-before-group", bytes(gap), "Gap"))
    v.append(("trailing-bytes", good + bytes(4), "Trailing"))
    v.append(("sid-revision-2", patch(good, owner_at, "<B", 2), "SidRevision"))
    v.append(("sid-16-subs", patch(good, owner_at + 1, "<B", 16), "SidSubCount"))
    v.append(("acl-revision-4", patch(good, dacl_at, "<B", 4), "AclRevision"))
    v.append(("acl-sbz1", patch(good, dacl_at + 1, "<B", 1), "AclSbz"))
    v.append(("acl-sbz2", patch(good, dacl_at + 6, "<H", 1), "AclSbz"))
    # ACL slack: AclSize 4 bytes larger, with 4 zero bytes inside the ACL, the following components moved
    acl = pack_acl([(ALLOWED, 0, READ_DATA, U)])
    slack = patch(acl, 2, "<H", len(acl) + 4) + bytes(4)
    o, g = pack_sid(U), pack_sid(G)
    head = struct.pack("<BBHLLLL", 1, 0, SR_D, 20 + len(slack), 20 + len(slack) + len(o), 0, 20)
    v.append(("acl-slack", head + slack + o + g, "AclSize"))
    v.append(("acl-size-past-end", patch(Spec(SR_D, None, None, None, [(ALLOWED, 0, READ_DATA, U)]).bytes(),
                                         20 + 2, "<H", 200), "AclSize"))
    # AceCount 2 with room for 1: the second ACE runs past the ACL
    v.append(("ace-count-overrun", patch(good, dacl_at + 4, "<H", 2), "AceSize"))
    # an ACE 4 bytes larger than its SID (padding), ACL and layout adjusted
    a = pack_ace((ALLOWED, 0, READ_DATA, U))
    a = patch(a, 2, "<H", len(a) + 4) + bytes(4)
    acl = struct.pack("<BBHHH", 2, 0, 8 + len(a), 1, 0) + a
    v.append(("ace-padded", struct.pack("<BBHLLLL", 1, 0, SR_D, 0, 0, 0, 20) + acl, "AceSize"))
    v.append(("ace-flag-0x20", patch(good, dacl_at + 8 + 1, "<B", 0x20), "AceFlags"))
    # AceSize below the smallest ACE (8 fixed bytes + an 8-byte SID): refused before the mask or SID is read
    for n in (0, 4, 8, 12):
        v.append(("ace-size-%d" % n, patch(good, dacl_at + 8 + 2, "<H", n), "AceSize"))
    for t in (0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x0E, 0x0F, 0x10, 0x11, 0x12,
              0x13, 0x14, 0xFF):
        v.append(("ace-type-%02x" % t, patch(good, dacl_at + 8, "<B", t), "AceType"))
    v.append(("audit-ace-in-dacl", patch(good, dacl_at + 8, "<B", AUDIT), "AceTypeInWrongList"))
    sacl_good = Spec(SR | SACL_PRESENT, None, None, [(AUDIT, SA, DELETE, U)]).bytes()
    v.append(("allow-ace-in-sacl", patch(sacl_good, 20 + 8, "<B", ALLOWED), "AceTypeInWrongList"))
    v.append(("deny-ace-in-sacl", patch(sacl_good, 20 + 8, "<B", DENIED), "AceTypeInWrongList"))
    # a SID inside an ACE whose count claims more sub-authorities than the ACE holds
    v.append(("ace-sid-truncated", patch(good, dacl_at + 8 + 8 + 1, "<B", 6), "Truncated"))
    return v


# ---- the access walk (0.23 text) ----

def mapg(mask):
    out = mask & ~(GENERIC_ALL | GENERIC_EXECUTE | GENERIC_WRITE | GENERIC_READ) & 0xFFFFFFFF
    for g, spec in MAPPING.items():
        if mask & g:
            out |= spec
    return out


VALID = FILE_ALL | ACCESS_SYSTEM_SECURITY | GENERIC_ALL | GENERIC_EXECUTE | GENERIC_WRITE | GENERIC_READ


def check(spec, user, groups, req):
    if req == 0 or req & ~VALID:
        return "invalid"
    want = mapg(req)
    never = want & ACCESS_SYSTEM_SECURITY
    wanted = want & ~ACCESS_SYSTEM_SECURITY
    if spec.dacl is None:
        return "allow" if never == 0 else "deny:%08x" % never
    holds = lambda s: s == user or s in groups
    is_owner = spec.owner is not None and holds(spec.owner)
    owner_rights = any(s == OWNER_RIGHTS for _, _, _, s in spec.dacl)
    granted = (READ_CONTROL | WRITE_DAC) & wanted if is_owner and not owner_rights else 0
    for t, flags, mask, s in spec.dacl:
        if granted == wanted:
            break
        if flags & IO:
            continue
        if s in (CREATOR_OWNER, CREATOR_GROUP):
            continue
        if s == OWNER_RIGHTS:
            if not is_owner:
                continue
        elif s not in (EVERYONE, AUTH_USERS) and not holds(s):
            continue
        bits = mapg(mask) & wanted & ~granted
        if t == ALLOWED:
            granted |= bits
        elif t == DENIED and bits:
            return "deny:%08x" % (want & ~granted)
    ungranted = (wanted & ~granted) | never
    return "allow" if ungranted == 0 else "deny:%08x" % ungranted


def acc_cases():
    D = lambda *aces, owner=U, ctl=SR_D, sacl=None: Spec(ctl | (SACL_PRESENT if sacl is not None else 0), owner, G,
                                                        sacl, list(aces))
    c = []
    add = lambda name, spec, user, groups, req: c.append((name, spec, user, groups, req))
    add("allow-then-deny", D((ALLOWED, 0, READ_DATA, U), (DENIED, 0, READ_DATA, U)), U, [], READ_DATA)
    add("deny-then-allow", D((DENIED, 0, READ_DATA, U), (ALLOWED, 0, READ_DATA, U)), U, [], READ_DATA)
    add("partial-grants-user-and-group", D((ALLOWED, 0, READ_DATA, U), (ALLOWED, 0, WRITE_DATA, G)), U, [G],
        READ_DATA | WRITE_DATA)
    add("partial-grants-without-group", D((ALLOWED, 0, READ_DATA, U), (ALLOWED, 0, WRITE_DATA, G)), U, [],
        READ_DATA | WRITE_DATA)
    # a deny meeting only an already-granted bit, while another bit is still pending, denies nothing (mutant (e))
    add("deny-of-granted-bit-mid-walk", D((ALLOWED, 0, READ_DATA, U), (DENIED, 0, READ_DATA, U),
                                          (ALLOWED, 0, WRITE_DATA, U)), U, [], READ_DATA | WRITE_DATA)
    add("deny-of-other-bits-after-grant", D((ALLOWED, 0, READ_DATA, U), (DENIED, 0, WRITE_DATA, U)), U, [],
        READ_DATA)
    add("deny-meets-ungranted", D((ALLOWED, 0, READ_DATA, U), (DENIED, 0, WRITE_DATA, U)), U, [],
        READ_DATA | WRITE_DATA)
    add("null-dacl-present-offset-0", Spec(SR_D, O, None, None, None), U, [], READ_DATA | WRITE_DATA | DELETE)
    add("null-dacl-flag-clear", Spec(SR, O, None, None, None), U, [], FILE_ALL)
    add("null-dacl-access-system-security", Spec(SR_D, U, None, None, None), U, [],
        READ_DATA | ACCESS_SYSTEM_SECURITY)
    add("empty-dacl-non-owner", D(owner=O), U, [], READ_CONTROL)
    add("empty-dacl-owner-implicit", D(), U, [], READ_CONTROL | WRITE_DAC)
    add("empty-dacl-owner-other-bit", D(), U, [], READ_DATA)
    add("empty-dacl-owner-less", Spec(SR_D, None, None, None, []), U, [], READ_CONTROL)
    add("inherit-only-skipped", D((ALLOWED, IO | OI, READ_DATA, U)), U, [], READ_DATA)
    add("inherit-flags-effective", D((ALLOWED, OI | CI, READ_DATA, U)), U, [], READ_DATA)
    add("owner-implicit-beside-other-ace", D((ALLOWED, 0, READ_DATA, O)), U, [], WRITE_DAC)
    add("owner-deny-does-not-revoke-implicit", D((DENIED, 0, WRITE_DAC, U)), U, [], WRITE_DAC)
    add("owner-rights-suppresses-implicit", D((ALLOWED, 0, READ_CONTROL, OWNER_RIGHTS), (DENIED, 0, WRITE_DAC, U)),
        U, [], WRITE_DAC)
    add("owner-rights-inherit-only-suppresses", D((ALLOWED, IO | CI, READ_DATA, OWNER_RIGHTS)), U, [],
        READ_CONTROL)
    add("owner-rights-matches-owner", D((ALLOWED, 0, READ_DATA, OWNER_RIGHTS)), U, [], READ_DATA)
    add("owner-rights-not-non-owner", D((ALLOWED, 0, READ_DATA, OWNER_RIGHTS)), O, [], READ_DATA)
    add("owner-everyone-confers-nothing", D(owner=EVERYONE), U, [], READ_CONTROL)
    add("owner-authenticated-users-confers-nothing", D(owner=AUTH_USERS), U, [], READ_CONTROL)
    add("owner-is-callers-group", D(owner=G), U, [G], READ_CONTROL)
    add("creator-owner-effective-inert", D((ALLOWED, 0, READ_DATA, CREATOR_OWNER)), U, [], READ_DATA)
    add("creator-group-effective-inert", D((ALLOWED, 0, READ_DATA, CREATOR_GROUP)), U, [G], READ_DATA)
    add("everyone-matches", D((ALLOWED, 0, READ_DATA, EVERYONE), owner=O), U, [], READ_DATA)
    add("authenticated-users-matches", D((ALLOWED, 0, READ_DATA, AUTH_USERS), owner=O), U, [], READ_DATA)
    add("unrelated-sid-no-match", D((ALLOWED, 0, READ_DATA, O), owner=O), U, [G], READ_DATA)
    add("generic-read-in-ace", D((ALLOWED, 0, GENERIC_READ, U), owner=O), U, [], 0x120089)
    add("generic-write-deny-in-ace", D((DENIED, 0, GENERIC_WRITE, U), (ALLOWED, 0, GENERIC_ALL, U), owner=O), U, [],
        WRITE_DATA)
    add("generic-all-allow-in-ace", D((ALLOWED, 0, GENERIC_ALL, U), owner=O), U, [], FILE_ALL)
    add("generic-read-in-request", D((ALLOWED, 0, FILE_ALL, U), owner=O), U, [], GENERIC_READ)
    add("generic-execute-in-request-short", D((ALLOWED, 0, READ_DATA, U), owner=O), U, [], GENERIC_EXECUTE)
    add("access-system-security-never", D((ALLOWED, 0, ACCESS_SYSTEM_SECURITY | READ_DATA, U), owner=O), U, [],
        ACCESS_SYSTEM_SECURITY)
    add("no-traverse-bypass", D((ALLOWED, 0, READ_DATA, U), owner=O), U, [], TRAVERSE)
    add("audit-ace-grants-nothing", D(owner=O, sacl=[(AUDIT, SA, FILE_ALL, U)]), U, [], READ_DATA)
    # (#684 review) a deny reaches the caller through a group, Everyone or OWNER RIGHTS, each with its PRESERVE
    add("deny-via-group", D((DENIED, 0, READ_DATA, G), (ALLOWED, 0, READ_DATA, U), owner=O), U, [G], READ_DATA)
    add("deny-via-group-not-member", D((DENIED, 0, READ_DATA, G), (ALLOWED, 0, READ_DATA, U), owner=O), U, [],
        READ_DATA)
    add("deny-via-everyone", D((DENIED, 0, WRITE_DATA, EVERYONE), (ALLOWED, 0, FILE_ALL, U), owner=O), U, [],
        WRITE_DATA)
    add("deny-via-everyone-other-bit", D((DENIED, 0, WRITE_DATA, EVERYONE), (ALLOWED, 0, FILE_ALL, U), owner=O), U,
        [], READ_DATA)
    add("deny-via-owner-rights-owner", D((DENIED, 0, WRITE_DAC, OWNER_RIGHTS), (ALLOWED, 0, WRITE_DAC, U)), U, [],
        WRITE_DAC)
    add("deny-via-owner-rights-non-owner", D((DENIED, 0, WRITE_DAC, OWNER_RIGHTS), (ALLOWED, 0, WRITE_DAC, U),
                                             owner=O), U, [], WRITE_DAC)
    # (#684 review) the owner's implicit rights from above: only READ_CONTROL and WRITE_DAC, never DELETE or WRITE_OWNER
    add("empty-dacl-owner-delete", D(), U, [], DELETE)
    add("empty-dacl-owner-write-owner", D(), U, [], WRITE_OWNER)
    add("owner-deny-delete", D((DENIED, 0, DELETE, U)), U, [], DELETE)
    add("owner-allow-delete", D((ALLOWED, 0, DELETE, U)), U, [], DELETE)
    # (#684 review) an inherited ACE (INHERITED, NO_PROPAGATE, not INHERIT_ONLY) is in effect
    add("inherited-deny-effective", D((DENIED, INH, READ_DATA, U), (ALLOWED, 0, READ_DATA, U), owner=O), U, [],
        READ_DATA)
    add("inherited-no-propagate-allow-effective", D((ALLOWED, INH | NP, READ_DATA, U), owner=O), U, [], READ_DATA)
    # (#684 review) the deny diagnostic is every bit still ungranted, not only the bits the deny ACE named
    add("deny-diagnostic-all-ungranted", D((ALLOWED, 0, READ_DATA, U), (DENIED, 0, WRITE_DATA, U), owner=O), U, [],
        READ_DATA | WRITE_DATA | DELETE)
    add("invalid-zero", D(), U, [], 0)
    add("invalid-maximum-allowed", D(), U, [], MAXIMUM_ALLOWED)
    add("invalid-unknown-bit", D(), U, [], 0x00000200)
    add("invalid-unknown-high-bit", D(), U, [], 0x00800000)
    return c


def sid_hex(s):
    return pack_sid(s).hex()


def render():
    sd = ["# SEAM-14 0.23 CT-AUZ-23 (binary half) vectors, written by tools/fixture-ref/windows_sd_ref.py (independent",
          "# of the code). accept <name> <hex> <fields> <reencode same|differs>; reject <name> <hex> <reason>."]
    witness = 0
    for name, spec in ACCEPT:
        b = spec.bytes()
        if b != spec.witness():
            raise SystemExit("layout witness disagrees on %s" % name)
        witness += 1
        sd.append("accept %s %s %s reencode=same" % (name, b.hex(), fields(spec).replace(" ", ",")))
    base = ACCEPT[0][1]
    of = owner_first(base)
    sd.append("accept %s %s %s reencode=differs" % ("owner-first-layout", of.hex(), fields(base).replace(" ", ",")))
    rejects = reject_vectors()
    for name, b, reason in rejects:
        sd.append("reject %s %s %s" % (name, b.hex(), reason))
    sd.append("count accept=%d reject=%d" % (len(ACCEPT) + 1, len(rejects)))

    acc = ["# SEAM-14 0.23 CT-AUZ-22 vectors, written by tools/fixture-ref/windows_sd_ref.py (independent of the code).",
           "# case <name> <sd hex> <user sid hex> <group sid hex,...|-> <request hex> <allow|deny:<ungranted hex>|invalid>"]
    cases = acc_cases()
    for name, spec, user, groups, req in cases:
        b = spec.bytes()
        if b != spec.witness():
            raise SystemExit("layout witness disagrees on %s" % name)
        witness += 1
        g = ",".join(sid_hex(x) for x in groups) or "-"
        acc.append("case %s %s %s %s %08x %s" % (name, b.hex(), sid_hex(user), g, req, check(spec, user, groups, req)))
    acc.append("count case=%d" % len(cases))
    return "\n".join(sd) + "\n", "\n".join(acc) + "\n", witness


def main():
    sd, acc, witness = render()
    if "--print" in sys.argv:
        sys.stdout.write(sd + acc)
        return
    if "--check" in sys.argv:
        ok = True
        for path, text in ((OUT_SD, sd), (OUT_ACCESS, acc)):
            with open(path) as f:
                if f.read() != text:
                    print("MISMATCH", path)
                    ok = False
        print("windows_sd_ref: %d descriptors agree across both packers; vectors %s" % (witness,
              "match" if ok else "DIFFER"))
        sys.exit(0 if ok else 1)
    for path, text in ((OUT_SD, sd), (OUT_ACCESS, acc)):
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w") as f:
            f.write(text)
    print("windows_sd_ref: wrote %s and %s (%d descriptors agree across both packers)" % (OUT_SD, OUT_ACCESS, witness))


if __name__ == "__main__":
    main()
