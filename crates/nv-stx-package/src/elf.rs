//! Bounded ELF facts of an entrypoint, captured while it streams (SEAM-19 §3.15 steps 5 and 9; 0.9, CT-DEP-48).
//!
//! The verifier stages every file through a write-only sink and never reads it back, so the facts step 9 needs come
//! from one pass: a bounded prefix (the ELF and program headers, `PT_INTERP` and, in real layouts, the dynamic
//! string table) plus the bytes of `PT_DYNAMIC` wherever it lies, at most [`DYN_MAX`]. There is never a second full
//! copy. A layout the bounded capture cannot see (program headers or the string table outside the prefix) is refused,
//! never skipped. `tools/fixture-ref/nvx.py` applies the same bounds, so both verifiers give the same verdict.
//! Since SEAM-19 0.16 the one `PT_INTERP` loader is keyed by the manifest triple (§3.28.2). For a core artifact
//! (`core`, `data-service`, `kms-service`, `management-service`) on a `generic-host` target every shipped file is captured the same way, one at a time, so step 7 can read each ELF's `DT_SONAME` and
//! `DT_NEEDED` names (§3.28.2, D35 item 2; [`ElfCapture::pinned_link`]).

use crate::manifest::TargetTriple;

/// Decoded bytes kept from the start of every entrypoint (measured: `.dynstr` ends below 8 KiB in the real binaries).
pub(crate) const ELF_PREFIX: usize = 256 << 10;
/// Bytes of the ELF header kept per entrypoint after its capture ends (step 5 reads class, data and machine).
pub(crate) const HEAD: usize = 64;
/// Largest `PT_DYNAMIC` accepted (real binaries: 512 bytes).
const DYN_MAX: u64 = 64 << 10;
const PH_SIZE: u64 = 56;
/// `DT_NEEDED` prefixes of embedded interpreter runtimes (a heuristic: a static interpreter is out of scope).
const INTERPRETER_RUNTIMES: [&str; 7] = [
    "libpython",
    "libperl",
    "libruby",
    "libnode",
    "liblua",
    "libtcl",
    "libjvm",
];
const DT_NULL: u64 = 0;
const DT_NEEDED: u64 = 1;
const DT_STRTAB: u64 = 5;
const DT_STRSZ: u64 = 10;
const DT_SONAME: u64 = 14;
const DT_VERNEED: u64 = 0x6fff_fffe;
const DT_VERNEEDNUM: u64 = 0x6fff_ffff;
/// Bounds of the version-needs walk (real binaries: 2-4 files, under 40 versions).
const VERNEED_MAX: u64 = 64;
const VERNAUX_MAX: u64 = 1024;

fn rd(b: &[u8], off: u64, n: usize) -> Option<u64> {
    let start = usize::try_from(off).ok()?;
    let bytes = b.get(start..start.checked_add(n)?)?;
    let mut v = [0u8; 8];
    v.get_mut(..n)?.copy_from_slice(bytes);
    Some(u64::from_le_bytes(v))
}

struct Phdrs {
    /// (p_offset, p_vaddr, p_filesz) of every `PT_LOAD`.
    loads: Vec<(u64, u64, u64)>,
    dynamic: Option<(u64, u64)>,
    interp: Option<(u64, u64)>,
}

enum PhErr {
    /// The program headers are not complete in the bytes seen so far.
    Incomplete,
    Bad(&'static str),
}

/// Program headers from the prefix; `Ok(None)` for an ELF without any (no dynamic facts to check).
fn program_headers(prefix: &[u8]) -> Result<Option<Phdrs>, PhErr> {
    let (Some(phoff), Some(phentsize), Some(phnum)) = (
        rd(prefix, 0x20, 8),
        rd(prefix, 0x36, 2),
        rd(prefix, 0x38, 2),
    ) else {
        return Err(PhErr::Incomplete);
    };
    if phnum == 0 {
        return Ok(None);
    }
    if phentsize != PH_SIZE {
        return Err(PhErr::Bad("program header size is not 56"));
    }
    let end = phnum
        .checked_mul(PH_SIZE)
        .and_then(|n| n.checked_add(phoff))
        .ok_or(PhErr::Bad("program header table overflows"))?;
    if end > u64::try_from(prefix.len()).unwrap_or(u64::MAX) {
        return Err(PhErr::Incomplete);
    }
    let mut p = Phdrs {
        loads: Vec::new(),
        dynamic: None,
        interp: None,
    };
    for i in 0..phnum {
        let h = i
            .checked_mul(PH_SIZE)
            .and_then(|n| n.checked_add(phoff))
            .ok_or(PhErr::Bad("program header offset overflows"))?;
        let field = |o: u64, n: usize| {
            h.checked_add(o)
                .and_then(|at| rd(prefix, at, n))
                .ok_or(PhErr::Bad("program header outside the prefix"))
        };
        let (kind, off, vaddr, filesz) = (field(0, 4)?, field(8, 8)?, field(16, 8)?, field(32, 8)?);
        match kind {
            1 => p.loads.push((off, vaddr, filesz)),
            2 if p.dynamic.is_none() => p.dynamic = Some((off, filesz)),
            2 => return Err(PhErr::Bad("more than one PT_DYNAMIC")),
            3 if p.interp.is_none() => p.interp = Some((off, filesz)),
            3 => return Err(PhErr::Bad("more than one PT_INTERP")),
            _ => {}
        }
    }
    Ok(Some(p))
}

#[derive(Default)]
enum DynState {
    #[default]
    Unknown,
    Absent,
    Range {
        off: u64,
        len: u64,
    },
    Bad(&'static str),
}

/// What [`crate::verify`] keeps of one entrypoint while it streams.
pub(crate) struct ElfCapture {
    pub(crate) prefix: Vec<u8>,
    pos: u64,
    state: DynState,
    /// Bytes of `PT_DYNAMIC` at file offsets at or beyond `ELF_PREFIX`.
    tail: Vec<u8>,
    /// The manifest triple, which keys the one loader `PT_INTERP` may name (SEAM-19 0.16 §3.28.2). `None` when the
    /// manifest's triple is outside the closed list: every `PT_INTERP` is then refused (fail closed), and step 3
    /// refuses the artifact before step 9 reads this verdict.
    triple: Option<TargetTriple>,
}

impl ElfCapture {
    pub(crate) fn new(triple: Option<TargetTriple>) -> Self {
        Self {
            prefix: Vec::new(),
            pos: 0,
            state: DynState::default(),
            tail: Vec::new(),
            triple,
        }
    }

    pub(crate) fn push(&mut self, data: &[u8]) {
        let start = self.pos;
        let room = ELF_PREFIX.saturating_sub(self.prefix.len()).min(data.len());
        self.prefix
            .extend_from_slice(data.get(..room).unwrap_or(&[]));
        self.pos = start.saturating_add(u64::try_from(data.len()).unwrap_or(u64::MAX));
        if matches!(self.state, DynState::Unknown) {
            self.state = match program_headers(&self.prefix) {
                Ok(None) => DynState::Absent,
                Ok(Some(Phdrs { dynamic: None, .. })) => DynState::Absent,
                Ok(Some(Phdrs {
                    dynamic: Some((_, len)),
                    ..
                })) if len > DYN_MAX => DynState::Bad("PT_DYNAMIC is larger than 64 KiB"),
                Ok(Some(Phdrs {
                    dynamic: Some((off, len)),
                    ..
                })) => DynState::Range { off, len },
                Err(PhErr::Incomplete) if self.prefix.len() >= ELF_PREFIX => {
                    DynState::Bad("program headers outside the bounded prefix")
                }
                Err(PhErr::Incomplete) => DynState::Unknown,
                Err(PhErr::Bad(why)) => DynState::Bad(why),
            };
        }
        if let DynState::Range { off, len } = self.state {
            // capture the part of this chunk that lies in PT_DYNAMIC and beyond the prefix
            let p = u64::try_from(ELF_PREFIX).unwrap_or(u64::MAX);
            let lo = off.max(p).max(start);
            let hi = off.saturating_add(len).min(self.pos);
            if lo < hi {
                let a = usize::try_from(lo.saturating_sub(start)).unwrap_or(usize::MAX);
                let b = usize::try_from(hi.saturating_sub(start)).unwrap_or(usize::MAX);
                self.tail.extend_from_slice(data.get(a..b).unwrap_or(&[]));
            }
        }
    }

    /// Whether more bytes can change nothing [`Self::pinned_link`] reads: the prefix is full and the dynamic section
    /// is absent, refused, or captured to its end. A reader of an unpacked tree ([`crate::verify::files_vendor_linked`])
    /// stops there instead of reading the rest of a large file.
    pub(crate) fn complete(&self) -> bool {
        self.prefix.len() >= ELF_PREFIX
            && match self.state {
                DynState::Unknown => false,
                DynState::Absent | DynState::Bad(_) => true,
                DynState::Range { off, len } => self.pos >= off.saturating_add(len),
            }
    }

    /// The bytes of `PT_DYNAMIC`, from the prefix and the captured tail; `None` if they are not all present.
    fn dynamic_bytes(&self, off: u64, len: u64) -> Option<Vec<u8>> {
        let p = u64::try_from(self.prefix.len()).ok()?;
        let end = off.checked_add(len)?;
        let mut out = Vec::new();
        if off < p {
            let a = usize::try_from(off).ok()?;
            let b = usize::try_from(end.min(p)).ok()?;
            out.extend_from_slice(self.prefix.get(a..b)?);
        }
        out.extend_from_slice(&self.tail);
        (u64::try_from(out.len()).ok()? == len).then_some(out)
    }

    /// Ends the capture when the file ends: the first [`HEAD`] bytes (step 5) and step 9's verdict. The capture is
    /// dropped here, so at most one exists at a time and the verifier stays within SEAM-19 §3.23's 4 MiB of buffers.
    #[cfg(test)]
    pub(crate) fn finish(self) -> (Vec<u8>, Result<(), &'static str>) {
        let f = self.finish_classified(|_| None);
        (f.head, f.verdict)
    }

    /// Ends the capture: the 64-byte head (step 5), step 9's verdict, and, for SEAM-16 V8 (§3.6.1, step 8), the first
    /// `DT_NEEDED` name `classify` puts in each class. Only those two names survive the file, each at most
    /// [`NEEDED_NAME_MAX`] bytes, so the retained state stays bounded however many names the entrypoint lists. When the
    /// dynamic section cannot be read no name is reported and step 9 refuses the entrypoint.
    pub(crate) fn finish_classified(
        self,
        classify: impl Fn(&[u8]) -> Option<NeededClass>,
    ) -> Finished {
        let (verdict, names) = self.inspect();
        let glibc_need = self.glibc_need();
        let mut first = [None, None];
        for name in names {
            if let Some(class) = classify(name) {
                let slot = match class {
                    NeededClass::CxxRuntime => &mut first[0],
                    NeededClass::Other => &mut first[1],
                };
                if slot.is_none() {
                    let shown = name.get(..NEEDED_NAME_MAX).unwrap_or(name);
                    *slot = Some(String::from_utf8_lossy(shown).into_owned());
                }
            }
        }
        let [cxx, other] = first;
        let mut head = self.prefix;
        head.truncate(HEAD);
        Finished {
            head,
            verdict,
            glibc_need,
            undeclared_cxx: cxx,
            undeclared_other: other,
        }
    }

    /// Step 5 (WP-D0-02, XO ruling of 7 November 2026): the highest `GLIBC_<release version>` the entrypoint's
    /// `DT_VERNEED` table names, `Ok(None)` when it has none. Only an ELF whose program headers and dynamic section read
    /// cleanly is inspected; any other structure is step 9's to refuse, so it gives `Ok(None)` here. The table and its
    /// names must lie in the prefix. Other names (`GLIBC_PRIVATE`, `GCC_3.0`) are ignored. `tools/fixture-ref/nvx.py`
    /// `glibc_need` applies the same rules and bounds.
    fn glibc_need(&self) -> Result<Option<Vec<u64>>, &'static str> {
        let Ok(Some(phdrs)) = program_headers(&self.prefix) else {
            return Ok(None);
        };
        let DynState::Range { off, len } = self.state else {
            return Ok(None);
        };
        let Some(dynamic) = self.dynamic_bytes(off, len) else {
            return Ok(None);
        };
        let (mut strtab, mut strsz, mut verneed, mut num) = (None, None, None, None);
        let mut terminated = false;
        for e in dynamic.as_chunks::<16>().0 {
            let (tag, val) = (rd(e, 0, 8).unwrap_or(0), rd(e, 8, 8).unwrap_or(0));
            match tag {
                DT_NULL => {
                    terminated = true;
                    break;
                }
                DT_STRTAB => strtab = Some(val),
                DT_STRSZ => strsz = Some(val),
                DT_VERNEED => verneed = Some(val),
                DT_VERNEEDNUM => num = Some(val),
                _ => {}
            }
        }
        let (true, Some(vn_vaddr)) = (terminated, verneed) else {
            return Ok(None);
        };
        let num = num.unwrap_or(0);
        if num == 0 {
            return Err("DT_VERNEED without DT_VERNEEDNUM");
        }
        if num > VERNEED_MAX {
            return Err("too many version-needs entries");
        }
        let (Some(st_vaddr), Some(size)) = (strtab, strsz) else {
            return Err("DT_VERNEED without DT_STRTAB and DT_STRSZ");
        };
        let to_off = |va: u64| {
            phdrs
                .loads
                .iter()
                .find(|(_, lva, sz)| va >= *lva && va.saturating_sub(*lva) < *sz)
                .and_then(|(o, lva, _)| o.checked_add(va.saturating_sub(*lva)))
        };
        let table = to_off(st_vaddr)
            .and_then(|a| usize::try_from(a).ok())
            .and_then(|a| Some(a..a.checked_add(usize::try_from(size).ok()?)?))
            .and_then(|r| self.prefix.get(r))
            .ok_or("the dynamic string table lies outside the bounded prefix")?;
        let mut at = to_off(vn_vaddr).ok_or("DT_VERNEED is not inside a PT_LOAD")?;
        const OUTSIDE: &str = "the version-needs table lies outside the bounded prefix";
        let p = &self.prefix;
        let field = |base: u64, o: u64, n: usize| base.checked_add(o).and_then(|x| rd(p, x, n));
        let (mut best, mut aux_total): (Option<Vec<u64>>, u64) = (None, 0);
        for i in 0..num {
            let (Some(ver), Some(cnt), Some(aux), Some(next)) = (
                field(at, 0, 2),
                field(at, 2, 2),
                field(at, 8, 4),
                field(at, 12, 4),
            ) else {
                return Err(OUTSIDE);
            };
            if ver != 1 {
                return Err("a version-needs entry is not version 1");
            }
            let mut a = at.checked_add(aux).ok_or(OUTSIDE)?;
            for j in 0..cnt {
                aux_total = aux_total.saturating_add(1);
                if aux_total > VERNAUX_MAX {
                    return Err("too many version-needs entries");
                }
                let (Some(name_at), Some(anext)) = (field(a, 8, 4), field(a, 12, 4)) else {
                    return Err(OUTSIDE);
                };
                let name = usize::try_from(name_at)
                    .ok()
                    .and_then(|x| table.get(x..))
                    .filter(|s| !s.is_empty())
                    .ok_or("a version name lies outside the string table")?;
                let end = name
                    .iter()
                    .position(|c| *c == 0)
                    .ok_or("a version name is not terminated")?;
                let v = name
                    .get(..end)
                    .and_then(|n| n.strip_prefix(b"GLIBC_"))
                    .and_then(|r| std::str::from_utf8(r).ok())
                    .and_then(|r| crate::verify::release_version(r, 3));
                if let Some(v) = v
                    && best
                        .as_deref()
                        .is_none_or(|b| !crate::verify::version_le(&v, b))
                {
                    best = Some(v);
                }
                if j.saturating_add(1) < cnt {
                    if anext == 0 {
                        return Err("a version-needs aux chain ends early");
                    }
                    a = a.checked_add(anext).ok_or(OUTSIDE)?;
                }
            }
            if i.saturating_add(1) < num {
                if next == 0 {
                    return Err("the version-needs chain ends early");
                }
                at = at.checked_add(next).ok_or(OUTSIDE)?;
            }
        }
        Ok(best)
    }

    /// Step 9's interpreter rules (SEAM-19 INV-DEP-10, CT-DEP-48): a reason when the entrypoint is refused.
    #[cfg(test)]
    pub(crate) fn check(&self) -> Result<(), &'static str> {
        self.inspect().0
    }

    /// Step 9's verdict and the `DT_NEEDED` names for V8.
    ///
    /// The verdict keeps step 9's order (SEAM-19 0.9): the `PT_INTERP` value, then the dynamic section, then each name
    /// in order (a malformed name or an interpreter runtime, whichever comes first). The names are the complete list
    /// whenever the program headers and the dynamic section parse and every name resolves, whatever the `PT_INTERP`
    /// value; otherwise none, so V8 never acts on a partial list (agreed with the `nvx.py` reference, nv-stx4).
    fn inspect(&self) -> (Result<(), &'static str>, Vec<&[u8]>) {
        let phdrs = match program_headers(&self.prefix) {
            Ok(None) => return (Ok(()), Vec::new()),
            Ok(Some(p)) => p,
            Err(PhErr::Incomplete) => {
                return (
                    Err("program headers outside the bounded prefix"),
                    Vec::new(),
                );
            }
            Err(PhErr::Bad(why)) => return (Err(why), Vec::new()),
        };
        let dynamic = self.dynamic_names(&phdrs);
        let names = match &dynamic {
            Ok(items) if items.iter().all(Result::is_ok) => {
                items.iter().filter_map(|r| r.ok()).collect()
            }
            _ => Vec::new(),
        };
        let verdict = self.interp_verdict(&phdrs).and_then(|()| {
            for item in dynamic? {
                let name = item?;
                if INTERPRETER_RUNTIMES
                    .iter()
                    .any(|r| name.starts_with(r.as_bytes()))
                {
                    return Err("the entrypoint links an interpreter runtime (DT_NEEDED)");
                }
            }
            Ok(())
        });
        (verdict, names)
    }

    /// Step 9's `PT_INTERP` rule: the triple's glibc loader, as a terminated path inside the prefix.
    fn interp_verdict(&self, phdrs: &Phdrs) -> Result<(), &'static str> {
        if let Some((off, len)) = phdrs.interp {
            let path = usize::try_from(off)
                .ok()
                .and_then(|a| Some(a..a.checked_add(usize::try_from(len).ok()?)?))
                .and_then(|r| self.prefix.get(r))
                .ok_or("PT_INTERP outside the bounded prefix")?;
            match (path.split_last(), self.triple) {
                (Some((0, name)), Some(t)) if name == t.elf_loader() => {}
                (Some((0, _)), Some(TargetTriple::Aarch64)) => {
                    return Err("PT_INTERP names a loader other than the aarch64 glibc loader");
                }
                (Some((0, _)), Some(TargetTriple::X86_64)) => {
                    return Err("PT_INTERP names a loader other than the x86-64 glibc loader");
                }
                (Some((0, _)), None) => {
                    return Err("PT_INTERP cannot be checked: the target triple is not supported");
                }
                _ => return Err("PT_INTERP is not a terminated path"),
            }
        }
        Ok(())
    }

    /// The `DT_NEEDED` names in order, each resolved or the reason it cannot be; `Err` when the dynamic section itself
    /// cannot be read.
    #[allow(clippy::type_complexity)] // one use; a named alias would hide the two error layers
    fn dynamic_names(
        &self,
        phdrs: &Phdrs,
    ) -> Result<Vec<Result<&[u8], &'static str>>, &'static str> {
        let (off, len) = match self.state {
            DynState::Absent => return Ok(Vec::new()),
            DynState::Bad(why) => return Err(why),
            DynState::Unknown => return Err("program headers outside the bounded prefix"),
            DynState::Range { off, len } => (off, len),
        };
        let dynamic = self
            .dynamic_bytes(off, len)
            .ok_or("PT_DYNAMIC runs past the end of the file")?;
        let (mut strtab, mut strsz, mut needed) = (None, None, Vec::new());
        let mut terminated = false;
        let (entries, _) = dynamic.as_chunks::<16>();
        for e in entries {
            let (tag, val) = (rd(e, 0, 8).unwrap_or(0), rd(e, 8, 8).unwrap_or(0));
            match tag {
                DT_NULL => {
                    terminated = true;
                    break;
                }
                DT_NEEDED => needed.push(val),
                DT_STRTAB => strtab = Some(val),
                DT_STRSZ => strsz = Some(val),
                _ => {}
            }
        }
        if !terminated {
            return Err("PT_DYNAMIC has no DT_NULL");
        }
        if needed.is_empty() {
            return Ok(Vec::new());
        }
        let (Some(vaddr), Some(size)) = (strtab, strsz) else {
            return Err("DT_NEEDED without DT_STRTAB and DT_STRSZ");
        };
        let table = self.string_table(phdrs, vaddr, size)?;
        Ok(needed
            .into_iter()
            .map(|at| {
                let name = usize::try_from(at)
                    .ok()
                    .and_then(|a| table.get(a..))
                    .ok_or("a DT_NEEDED offset lies outside the string table")?;
                let end = name
                    .iter()
                    .position(|c| *c == 0)
                    .ok_or("a DT_NEEDED name is not terminated")?;
                Ok(name.get(..end).unwrap_or(&[]))
            })
            .collect())
    }

    /// The dynamic string table at `vaddr` (`DT_STRTAB`, `DT_STRSZ` bytes), which must lie in the prefix.
    fn string_table(&self, phdrs: &Phdrs, vaddr: u64, size: u64) -> Result<&[u8], &'static str> {
        let table_off = phdrs
            .loads
            .iter()
            .find(|(_, va, sz)| vaddr >= *va && vaddr.saturating_sub(*va) < *sz)
            .and_then(|(o, va, _)| o.checked_add(vaddr.saturating_sub(*va)))
            .ok_or("DT_STRTAB is not inside a PT_LOAD")?;
        usize::try_from(table_off)
            .ok()
            .and_then(|a| Some(a..a.checked_add(usize::try_from(size).ok()?)?))
            .and_then(|r| self.prefix.get(r))
            .ok_or("the dynamic string table lies outside the bounded prefix")
    }

    /// SEAM-19 §3.28.2 step 7 (D35 item 2): the first `DT_SONAME` or `DT_NEEDED` name, in dynamic-section order, that
    /// `pinned` maps to a pinned vendor name; `Ok(None)` when none does or the file has no dynamic section. Read within
    /// step 9's bounds (the 256 KiB prefix, `PT_DYNAMIC` of at most 64 KiB, the string table in the prefix). A file that
    /// is not ELF64 little-endian, or whose names cannot all be read within those bounds up to the first pinned one, is
    /// `Err`: an unchecked name is never passed (fail closed). The caller has seen the ELF magic. Any shipped file, not
    /// only entrypoints; `tools/fixture-ref/nvx.py` `elf_link_names` applies the same rules.
    pub(crate) fn pinned_link(
        &self,
        pinned: impl Fn(&[u8]) -> Option<&'static str>,
    ) -> Result<Option<&'static str>, &'static str> {
        if self.prefix.get(4) != Some(&2) || self.prefix.get(5) != Some(&1) {
            return Err("not an ELF64 little-endian file");
        }
        let phdrs = match program_headers(&self.prefix) {
            Ok(None) => return Ok(None),
            Ok(Some(p)) => p,
            Err(PhErr::Incomplete) => return Err("program headers outside the bounded prefix"),
            Err(PhErr::Bad(why)) => return Err(why),
        };
        let (off, len) = match self.state {
            DynState::Absent => return Ok(None),
            DynState::Bad(why) => return Err(why),
            DynState::Unknown => return Err("program headers outside the bounded prefix"),
            DynState::Range { off, len } => (off, len),
        };
        let dynamic = self
            .dynamic_bytes(off, len)
            .ok_or("PT_DYNAMIC runs past the end of the file")?;
        let (mut strtab, mut strsz, mut names) = (None, None, Vec::new());
        let mut terminated = false;
        for e in dynamic.as_chunks::<16>().0 {
            let (tag, val) = (rd(e, 0, 8).unwrap_or(0), rd(e, 8, 8).unwrap_or(0));
            match tag {
                DT_NULL => {
                    terminated = true;
                    break;
                }
                DT_NEEDED | DT_SONAME => names.push(val),
                DT_STRTAB => strtab = Some(val),
                DT_STRSZ => strsz = Some(val),
                _ => {}
            }
        }
        if !terminated {
            return Err("PT_DYNAMIC has no DT_NULL");
        }
        if names.is_empty() {
            return Ok(None);
        }
        let (Some(vaddr), Some(size)) = (strtab, strsz) else {
            return Err("DT_SONAME or DT_NEEDED without DT_STRTAB and DT_STRSZ");
        };
        let table = self.string_table(&phdrs, vaddr, size)?;
        for at in names {
            let name = usize::try_from(at)
                .ok()
                .and_then(|a| table.get(a..))
                .ok_or("a DT_SONAME or DT_NEEDED offset lies outside the string table")?;
            let end = name
                .iter()
                .position(|c| *c == 0)
                .ok_or("a DT_SONAME or DT_NEEDED name is not terminated")?;
            if let Some(p) = pinned(name.get(..end).unwrap_or(&[])) {
                return Ok(Some(p));
            }
        }
        Ok(None)
    }
}

/// The longest `DT_NEEDED` name kept for a V8 refusal detail.
pub(crate) const NEEDED_NAME_MAX: usize = 128;

/// How SEAM-16 V8 (§3.6.1) classes a `DT_NEEDED` name that is neither in the base set nor declared.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum NeededClass {
    /// A C++ runtime (rule b).
    CxxRuntime,
    /// Any other library (rule c).
    Other,
}

/// What survives an entrypoint's capture.
pub(crate) struct Finished {
    pub(crate) head: Vec<u8>,
    pub(crate) verdict: Result<(), &'static str>,
    /// Step 5: the highest `GLIBC_x.y` the entrypoint needs (`DT_VERNEED`), or why it cannot be read.
    pub(crate) glibc_need: Result<Option<Vec<u64>>, &'static str>,
    pub(crate) undeclared_cxx: Option<String>,
    pub(crate) undeclared_other: Option<String>,
}

#[cfg(test)]
#[allow(
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::cast_possible_truncation
)]
mod tests {
    use super::*;

    /// An ELF64 LE stub: header, PT_LOAD over the file, optional PT_INTERP and PT_DYNAMIC (as `nvx.py`'s stub).
    fn stub(needed: &[&str], interp: Option<&[u8]>, strtab_vaddr: Option<u64>) -> Vec<u8> {
        stub_so(needed, None, interp, strtab_vaddr)
    }

    /// [`stub`] with an optional `DT_SONAME`, written after the `DT_NEEDED` entries.
    fn stub_so(
        needed: &[&str],
        soname: Option<&str>,
        interp: Option<&[u8]>,
        strtab_vaddr: Option<u64>,
    ) -> Vec<u8> {
        let nph = 2 + usize::from(interp.is_some());
        let mut b = vec![0u8; 64 + nph * 56];
        b[0..4].copy_from_slice(b"\x7fELF");
        b[4] = 2;
        b[5] = 1;
        b[6] = 1;
        b[0x12..0x14].copy_from_slice(&183u16.to_le_bytes());
        b[0x20..0x28].copy_from_slice(&64u64.to_le_bytes());
        b[0x36..0x38].copy_from_slice(&56u16.to_le_bytes());
        b[0x38..0x3A].copy_from_slice(&(nph as u16).to_le_bytes());
        let interp_off = b.len() as u64;
        if let Some(i) = interp {
            b.extend_from_slice(i);
        }
        let strtab_off = b.len() as u64;
        let mut offs = Vec::new();
        b.push(0);
        for n in needed {
            offs.push(b.len() as u64 - strtab_off);
            b.extend_from_slice(n.as_bytes());
            b.push(0);
        }
        let so_off = soname.map(|s| {
            let o = b.len() as u64 - strtab_off;
            b.extend_from_slice(s.as_bytes());
            b.push(0);
            o
        });
        let strsz = b.len() as u64 - strtab_off;
        while !b.len().is_multiple_of(8) {
            b.push(0);
        }
        let dyn_off = b.len() as u64;
        let ent = |t: u64, v: u64, b: &mut Vec<u8>| {
            b.extend_from_slice(&t.to_le_bytes());
            b.extend_from_slice(&v.to_le_bytes());
        };
        for o in &offs {
            ent(DT_NEEDED, *o, &mut b);
        }
        if let Some(o) = so_off {
            ent(DT_SONAME, o, &mut b);
        }
        ent(DT_STRTAB, strtab_vaddr.unwrap_or(strtab_off), &mut b);
        ent(DT_STRSZ, strsz, &mut b);
        ent(DT_NULL, 0, &mut b);
        let dyn_len = b.len() as u64 - dyn_off;
        let total = b.len() as u64;
        let ph = |i: usize, t: u32, off: u64, sz: u64, b: &mut Vec<u8>| {
            let h = 64 + i * 56;
            b[h..h + 4].copy_from_slice(&t.to_le_bytes());
            b[h + 8..h + 16].copy_from_slice(&off.to_le_bytes());
            b[h + 16..h + 24].copy_from_slice(&off.to_le_bytes());
            b[h + 32..h + 40].copy_from_slice(&sz.to_le_bytes());
        };
        ph(0, 1, 0, total, &mut b);
        ph(1, 2, dyn_off, dyn_len, &mut b);
        if let Some(i) = interp {
            ph(2, 3, interp_off, i.len() as u64, &mut b);
        }
        b
    }

    fn verdict_for(t: Option<TargetTriple>, b: &[u8], chunk: usize) -> Result<(), &'static str> {
        let mut c = ElfCapture::new(t);
        for part in b.chunks(chunk) {
            c.push(part);
        }
        c.check()
    }

    fn verdict(b: &[u8], chunk: usize) -> Result<(), &'static str> {
        verdict_for(Some(TargetTriple::Aarch64), b, chunk)
    }

    const LOADER: &[u8] = b"/lib/ld-linux-aarch64.so.1\0";
    const X86_LOADER: &[u8] = b"/lib64/ld-linux-x86-64.so.2\0";

    /// SEAM-19 0.16 §3.28.2 (CT-DEP-72, step 9): the loader is keyed by the manifest triple, both ways, and an
    /// unsupported triple refuses every `PT_INTERP`.
    #[test]
    fn loader_is_keyed_by_the_triple() {
        let x86 = Some(TargetTriple::X86_64);
        let x86_ok = stub(&["libc.so.6"], Some(X86_LOADER), None);
        let arm_ok = stub(&["libc.so.6"], Some(LOADER), None);
        assert_eq!(verdict_for(x86, &x86_ok, 4096), Ok(()));
        assert_eq!(
            verdict_for(x86, &arm_ok, 4096),
            Err("PT_INTERP names a loader other than the x86-64 glibc loader")
        );
        assert_eq!(
            verdict(&x86_ok, 4096),
            Err("PT_INTERP names a loader other than the aarch64 glibc loader")
        );
        assert!(verdict_for(None, &arm_ok, 4096).is_err());
        assert!(verdict_for(None, &x86_ok, 4096).is_err());
        // no PT_INTERP at all: nothing keyed by the triple to refuse
        assert_eq!(
            verdict_for(x86, &stub(&["libc.so.6"], None, None), 4096),
            Ok(())
        );
    }

    #[test]
    fn real_layouts_pass_and_interpreter_runtimes_are_refused() {
        let ok = stub(&["libc.so.6", "libgcc_s.so.1"], Some(LOADER), None);
        for chunk in [1, 7, 4096, 1 << 20] {
            assert_eq!(verdict(&ok, chunk), Ok(()), "chunk {chunk}");
        }
        let py = stub(&["libc.so.6", "libpython3.12.so.1.0"], Some(LOADER), None);
        assert!(verdict(&py, 4096).is_err());
        for r in INTERPRETER_RUNTIMES {
            let lib = format!("{r}-x.so");
            assert!(
                verdict(&stub(&[lib.as_str()], None, None), 64).is_err(),
                "{r}"
            );
        }
        // no program headers at all (the existing golden stubs): nothing to check
        let mut bare = vec![0u8; 64];
        bare[..4].copy_from_slice(b"\x7fELF");
        assert_eq!(verdict(&bare, 64), Ok(()));
    }

    #[test]
    fn loader_and_malformed_sections_are_refused() {
        assert!(verdict(&stub(&["libc.so.6"], Some(b"/opt/x/ld.so\0"), None), 4096).is_err());
        assert!(
            verdict(
                &stub(&["libc.so.6"], Some(b"/lib/ld-linux-aarch64.so.1"), None),
                4096
            )
            .is_err()
        );
        assert!(verdict(&stub(&["libc.so.6"], None, Some(0x7fff_0000)), 4096).is_err());
        // PT_DYNAMIC past the end of the file
        let mut cut = stub(&["libc.so.6"], None, None);
        cut.truncate(cut.len() - 8);
        assert!(verdict(&cut, 4096).is_err());
        // no DT_NULL: overwrite the terminating entry's tag
        let mut open = stub(&["libc.so.6"], None, None);
        let n = open.len();
        open[n - 16..n - 8].copy_from_slice(&DT_NEEDED.to_le_bytes());
        assert!(verdict(&open, 4096).is_err());
    }

    fn classified(b: &[u8]) -> Finished {
        let mut c = ElfCapture::new(Some(TargetTriple::Aarch64));
        c.push(b);
        c.finish_classified(|name| (name != b"libc.so.6").then_some(NeededClass::Other))
    }

    /// The V8 name rule agreed with the `nvx.py` reference: names survive whenever the program headers and the dynamic
    /// section parse and every name resolves, whatever `PT_INTERP` holds; a partial list is never reported. Step 9's
    /// verdict keeps its order (`PT_INTERP`, the dynamic section, then each name in order).
    #[test]
    fn v8_names_need_a_complete_list_and_ignore_the_interp_value() {
        // a foreign loader is step 9's refusal, but the complete name list still reaches V8
        let foreign = classified(&stub(
            &["libc.so.6", "libfoo.so.1"],
            Some(b"/opt/x/ld.so\0"),
            None,
        ));
        assert!(foreign.verdict.is_err());
        assert_eq!(foreign.undeclared_other.as_deref(), Some("libfoo.so.1"));
        // paired positive: the same names under the right loader
        let ok = classified(&stub(&["libc.so.6", "libfoo.so.1"], Some(LOADER), None));
        assert_eq!(ok.verdict, Ok(()));
        assert_eq!(ok.undeclared_other.as_deref(), Some("libfoo.so.1"));
        // an interpreter runtime followed by a name whose offset is outside the string table: step 9 refuses on the
        // runtime (it comes first), and V8 gets no names because the list is incomplete
        let mut broken = stub(&["libpython3.12.so.1.0", "libfoo.so.1"], Some(LOADER), None);
        let n = broken.len();
        broken[n - 56..n - 48].copy_from_slice(&0xffff_u64.to_le_bytes()); // the second DT_NEEDED's value
        let f = classified(&broken);
        assert_eq!(
            f.verdict,
            Err("the entrypoint links an interpreter runtime (DT_NEEDED)")
        );
        assert_eq!(f.undeclared_other, None);
        // a complete list with an interpreter runtime keeps its names
        let py = classified(&stub(&["libpython3.12.so.1.0"], Some(LOADER), None));
        assert!(py.verdict.is_err());
        assert_eq!(py.undeclared_other.as_deref(), Some("libpython3.12.so.1.0"));
    }

    /// SEAM-19 §3.23 [ARCH]: verification buffers stay within 4 MiB. The verifier drives one capture at a time and
    /// keeps only `finish()`'s head, so 64 maximal entrypoints retain 64 x HEAD bytes, not 64 x 320 KiB (20 MiB).
    #[test]
    fn finish_keeps_only_the_head_so_64_entrypoints_stay_bounded() {
        let mut big = stub(&["libc.so.6"], Some(LOADER), None);
        big.resize(ELF_PREFIX + (128 << 10), 0x5a); // longer than the prefix: the capture fills completely
        let mut retained = Vec::new();
        let mut peak = 0usize;
        for _ in 0..64 {
            let mut c = ElfCapture::new(Some(TargetTriple::Aarch64));
            for part in big.chunks(64 << 10) {
                c.push(part);
            }
            peak = peak.max(c.prefix.len() + c.tail.len());
            let (head, verdict) = c.finish();
            assert_eq!(verdict, Ok(()));
            retained.push(head);
        }
        assert!(
            peak <= ELF_PREFIX + DYN_MAX as usize,
            "one live capture is bounded"
        );
        let kept: usize = retained.iter().map(Vec::len).sum();
        assert_eq!(kept, 64 * HEAD, "only the heads survive their files");
        assert!(
            kept + peak < 4 << 20,
            "within SEAM-19 §3.23's 4 MiB of verification buffers"
        );
    }

    #[test]
    fn dynamic_beyond_the_prefix_is_captured_and_a_far_string_table_is_refused() {
        // move PT_DYNAMIC past the prefix by padding before it: still parsed, from the captured tail
        let mut far = stub(&["libc.so.6"], None, None);
        let dyn_off =
            u64::from_le_bytes(far[64 + 56 + 8..64 + 56 + 16].try_into().unwrap()) as usize;
        let dyn_bytes = far[dyn_off..].to_vec();
        far.truncate(dyn_off);
        far.resize(ELF_PREFIX + 1000, 0);
        let new_off = far.len() as u64;
        far.extend_from_slice(&dyn_bytes);
        let total = far.len() as u64;
        far[64 + 8..64 + 16].copy_from_slice(&0u64.to_le_bytes());
        far[64 + 32..64 + 40].copy_from_slice(&total.to_le_bytes());
        far[64 + 56 + 8..64 + 56 + 16].copy_from_slice(&new_off.to_le_bytes());
        far[64 + 56 + 16..64 + 56 + 24].copy_from_slice(&new_off.to_le_bytes());
        for chunk in [999, 64 << 10] {
            assert_eq!(verdict(&far, chunk), Ok(()), "chunk {chunk}");
        }
        // the same with the string table moved beyond the prefix: refused, never skipped
        let mut table_far = far.clone();
        let strtab_entry = new_off as usize + 16; // after one DT_NEEDED entry
        table_far[strtab_entry + 8..strtab_entry + 16]
            .copy_from_slice(&(ELF_PREFIX as u64 + 10).to_le_bytes());
        assert!(verdict(&table_far, 64 << 10).is_err());
    }

    /// Step 5's `DT_VERNEED` read on a real layout: this test binary is a dynamically linked glibc ELF, so its
    /// highest `GLIBC_x.y` need is found within the bounded prefix (streamed in 64 KiB chunks as the verifier does),
    /// and it is a 2.x release at least 2.17 (the oldest glibc any supported target ships).
    #[test]
    fn a_real_binary_reports_its_glibc_need() {
        let me = std::fs::read(std::env::current_exe().unwrap()).unwrap();
        let mut c = ElfCapture::new(None);
        for chunk in me.chunks(64 << 10) {
            c.push(chunk);
        }
        let need = c.finish_classified(|_| None).glibc_need;
        let v = need.unwrap().expect("a glibc binary has DT_VERNEED");
        assert_eq!(v.first(), Some(&2), "{v:?}");
        assert!(crate::verify::version_le(&[2, 17], &v), "{v:?}");
    }

    /// Step 7's link names of `b`, streamed in `chunk`-byte parts, against a set holding only `libpinned.so.1`.
    fn pinned_of(b: &[u8], chunk: usize) -> Result<Option<&'static str>, &'static str> {
        let mut c = ElfCapture::new(None);
        for part in b.chunks(chunk) {
            c.push(part);
        }
        c.pinned_link(|n| (n == b"libpinned.so.1").then_some("libpinned.so.1"))
    }

    /// SEAM-19 §3.28.2 step 7: a pinned `DT_SONAME` or `DT_NEEDED` is found in a streamed shared object, wherever it sits
    /// in the list; unpinned names, no dynamic section and no names pass; a name that cannot be read is refused.
    #[test]
    fn step7_pinned_link_reads_soname_and_needed() {
        for chunk in [7, 64 << 10] {
            // DENY: the soname alone, a needed name alone, a needed name after unpinned ones
            let so = stub_so(&["libc.so.6"], Some("libpinned.so.1"), None, None);
            assert_eq!(pinned_of(&so, chunk), Ok(Some("libpinned.so.1")));
            let need = stub_so(
                &["libc.so.6", "libpinned.so.1"],
                Some("libfoo.so.1"),
                None,
                None,
            );
            assert_eq!(pinned_of(&need, chunk), Ok(Some("libpinned.so.1")));
            // PRESERVE: unpinned names, a near miss, and an ELF without a dynamic section
            let clean = stub_so(&["libc.so.6"], Some("libpinned.so.10"), None, None);
            assert_eq!(pinned_of(&clean, chunk), Ok(None));
            let mut no_dyn = stub(&[], None, None);
            no_dyn[64 + 56..64 + 60].copy_from_slice(&0u32.to_le_bytes()); // PT_DYNAMIC -> PT_NULL
            assert_eq!(pinned_of(&no_dyn, chunk), Ok(None));
            assert_eq!(pinned_of(&stub(&[], None, None), chunk), Ok(None));
        }
        // fail closed: a string table outside every PT_LOAD, an ELF32 file, and an offset past the table
        let far = stub_so(&[], Some("libpinned.so.1"), None, Some(0x7000_0000));
        assert_eq!(
            pinned_of(&far, 64 << 10),
            Err("DT_STRTAB is not inside a PT_LOAD")
        );
        let mut elf32 = stub_so(&[], Some("libfoo.so.1"), None, None);
        elf32[4] = 1;
        assert_eq!(
            pinned_of(&elf32, 64 << 10),
            Err("not an ELF64 little-endian file")
        );
        let mut past = stub_so(&[], Some("libfoo.so.1"), None, None);
        let n = past.len();
        past[n - 56..n - 48].copy_from_slice(&0xffff_u64.to_le_bytes()); // DT_SONAME's value
        assert_eq!(
            pinned_of(&past, 64 << 10),
            Err("a DT_SONAME or DT_NEEDED offset lies outside the string table")
        );
    }
}
