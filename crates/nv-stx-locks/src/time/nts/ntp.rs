//! The NTPv4 client exchange protected by NTS extension fields (RFC 8915 §5; RFC 5905 header; RFC 7822 extension
//! fields), and the time interval one verified reply yields (SEAM-06 §3.15.4 step 1's input).
//!
//! Sans-I/O: the caller sends [`Request::bytes`] over the UDP socket SEAM-12 grants it and hands the reply datagram
//! to [`Request::verify`], together with the boottime of send and receipt. Nothing here reads a clock (SEAM-06 rule 8:
//! the system realtime clock is never a source). The request carries no local time: its transmit timestamp is 8
//! random bytes, which the reply must echo as its origin timestamp.
//!
//! A reply counts only when it echoes this request's origin timestamp and unique identifier and its NTS
//! authenticator opens under the server-to-client key; the time fields are read only then. A Kiss-o'-Death, an
//! unsynchronized or out-of-range server, a malformed field or any trailing byte refuses the reply. Each cookie is
//! used once (RFC 8915 §5.7): building a request consumes it.

use super::ke::{MAX_COOKIE_LEN, MAX_COOKIES};
use super::siv::{SivError, SivKey, TAG_LEN};

const HEADER_LEN: usize = 48;
const EF_UNIQUE_ID: u16 = 0x0104;
const EF_COOKIE: u16 = 0x0204;
const EF_AUTH: u16 = 0x0404;
/// The unique identifier's length (RFC 8915 §5.3 requires at least 32 bytes).
pub const UNIQUE_ID_LEN: usize = 32;
/// The client nonce length (16 bytes, AES-SIV's block).
pub const NONCE_LEN: usize = 16;
const MIN_EF_LEN: usize = 16;
const MAX_EFS: usize = 16;
const MAX_SERVER_NONCE: usize = 64;
/// RFC 5905 MAXDISP: a root delay or dispersion at or past 16 s refuses the reply.
const MAX_ROOT_NS: u64 = 16_000_000_000;
/// Seconds from the NTP era-0 epoch (1900) to the Unix epoch.
const NTP_UNIX_OFFSET: i64 = 2_208_988_800;

/// Why a reply (or the sample it would give) was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NtpRefusal {
    /// Shorter than the 48-byte header.
    Short,
    /// Not mode 4 (server).
    NotServer,
    /// Not NTP version 4.
    Version,
    /// The origin timestamp is not this request's transmit value (a stray, spoofed or replayed reply).
    Origin,
    /// A malformed extension field, or more than 16.
    ExtensionField,
    /// No unique identifier, more than one, or not this request's.
    UniqueId,
    /// A Kiss-o'-Death `NTSN`: the server could not use the cookie; a new key exchange is needed (unauthenticated).
    Nak,
    /// Another Kiss-o'-Death code (unauthenticated).
    KissOfDeath([u8; 4]),
    /// No NTS authenticator.
    NoAuthenticator,
    /// Bytes follow the authenticator.
    NotLast,
    /// The authenticator does not open under the server-to-client key.
    Authentication,
    /// Leap indicator 3: the server is not synchronized.
    Unsynchronized,
    /// Stratum outside 1..=15.
    Stratum,
    /// Root delay or root dispersion at or past 16 s.
    RootDistance,
    /// The server's transmit time is before its receive time, or a timestamp is zero.
    ServerTimes,
    /// The receipt boottime is before the send boottime.
    LocalClock,
    /// The interval does not fit the Unix-nanosecond range.
    Range,
    /// A cookie is empty or longer than 1,024 bytes.
    Cookie,
    /// The CSPRNG or the AEAD refused (never expected).
    Crypto,
}

impl NtpRefusal {
    /// The status and log text.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Short => "ntp_short",
            Self::NotServer => "ntp_not_server",
            Self::Version => "ntp_version",
            Self::Origin => "ntp_origin",
            Self::ExtensionField => "ntp_extension_field",
            Self::UniqueId => "ntp_unique_id",
            Self::Nak => "nts_nak",
            Self::KissOfDeath(_) => "ntp_kiss_of_death",
            Self::NoAuthenticator => "nts_no_authenticator",
            Self::NotLast => "nts_not_last",
            Self::Authentication => "nts_authentication",
            Self::Unsynchronized => "ntp_unsynchronized",
            Self::Stratum => "ntp_stratum",
            Self::RootDistance => "ntp_root_distance",
            Self::ServerTimes => "ntp_server_times",
            Self::LocalClock => "local_clock",
            Self::Range => "range",
            Self::Cookie => "nts_cookie",
            Self::Crypto => "crypto",
        }
    }
}

impl From<SivError> for NtpRefusal {
    fn from(e: SivError) -> Self {
        match e {
            SivError::Authentication | SivError::Truncated => Self::Authentication,
            SivError::TooManyComponents | SivError::Crypto => Self::Crypto,
        }
    }
}

fn pad4(n: usize) -> usize {
    n.next_multiple_of(4)
}

fn push_ef(out: &mut Vec<u8>, ty: u16, body: &[u8]) {
    let len = pad4(4 + body.len()).max(MIN_EF_LEN);
    out.extend_from_slice(&ty.to_be_bytes());
    out.extend_from_slice(&u16::try_from(len).unwrap_or(u16::MAX).to_be_bytes());
    out.extend_from_slice(body);
    out.resize(out.len() + len - 4 - body.len(), 0);
}

/// One extension field: its type, its whole span in the packet and its body.
struct Ef {
    ty: u16,
    start: usize,
    body: core::ops::Range<usize>,
}

/// Walks the extension fields of `buf` from `at` to its end (RFC 7822 lengths: a multiple of 4, at least 16).
fn walk(buf: &[u8], mut at: usize) -> Result<Vec<Ef>, NtpRefusal> {
    let mut out = Vec::new();
    while at < buf.len() {
        if out.len() == MAX_EFS {
            return Err(NtpRefusal::ExtensionField);
        }
        let hdr = buf.get(at..at + 4).ok_or(NtpRefusal::ExtensionField)?;
        let ty = u16::from_be_bytes([hdr[0], hdr[1]]);
        let len = usize::from(u16::from_be_bytes([hdr[2], hdr[3]]));
        if len < MIN_EF_LEN || len % 4 != 0 || at + len > buf.len() {
            return Err(NtpRefusal::ExtensionField);
        }
        out.push(Ef {
            ty,
            start: at,
            body: at + 4..at + len,
        });
        at += len;
    }
    Ok(out)
}

/// An NTP timestamp as Unix nanoseconds. The era comes from the top bit (RFC 4330 §3): set means 1968-2036, clear
/// means 2036-2104, so no local clock is needed to place it. `None` for the all-zero (unset) timestamp.
#[must_use]
pub fn ntp_to_unix_ns(ts: u64) -> Option<i64> {
    if ts == 0 {
        return None;
    }
    let secs = i64::try_from(ts >> 32).ok()?;
    let era = if secs & 0x8000_0000 != 0 {
        0
    } else {
        1i64 << 32
    };
    let unix_secs = secs + era - NTP_UNIX_OFFSET;
    let frac_ns = i64::try_from(((ts & 0xffff_ffff) * 1_000_000_000) >> 32).ok()?;
    unix_secs.checked_mul(1_000_000_000)?.checked_add(frac_ns)
}

/// An NTP short format (16.16 seconds) value as nanoseconds.
fn short_to_ns(v: u32) -> u64 {
    (u64::from(v) * 1_000_000_000) >> 16
}

/// An NTS-protected request and what its reply must echo.
pub struct Request {
    /// The datagram to send.
    pub bytes: Vec<u8>,
    origin: [u8; 8],
    unique_id: [u8; UNIQUE_ID_LEN],
}

impl core::fmt::Debug for Request {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Request")
            .field("len", &self.bytes.len())
            .finish_non_exhaustive()
    }
}

impl Request {
    /// A request authenticated under `c2s` that spends `cookie`, with fresh random transmit value, unique identifier
    /// and nonce from aws-lc-rs's CSPRNG.
    ///
    /// # Errors
    /// `Cookie` for an empty or oversized cookie; `Crypto` if the CSPRNG or AEAD refuses.
    pub fn new(c2s: &SivKey, cookie: Vec<u8>) -> Result<Self, NtpRefusal> {
        let (mut origin, mut uid, mut nonce) = ([0u8; 8], [0u8; UNIQUE_ID_LEN], [0u8; NONCE_LEN]);
        for b in [&mut origin[..], &mut uid[..], &mut nonce[..]] {
            aws_lc_rs::rand::fill(b).map_err(|_| NtpRefusal::Crypto)?;
        }
        Self::with_values(c2s, cookie, origin, uid, nonce)
    }

    /// [`Request::new`] with caller-chosen random values (tests).
    ///
    /// # Errors
    /// As [`Request::new`].
    pub fn with_values(
        c2s: &SivKey,
        cookie: Vec<u8>,
        origin: [u8; 8],
        unique_id: [u8; UNIQUE_ID_LEN],
        nonce: [u8; NONCE_LEN],
    ) -> Result<Self, NtpRefusal> {
        if cookie.is_empty() || cookie.len() > MAX_COOKIE_LEN {
            return Err(NtpRefusal::Cookie);
        }
        let mut b = vec![0u8; HEADER_LEN];
        b[0] = 0x23; // LI 0, VN 4, mode 3 (client)
        b[40..48].copy_from_slice(&origin);
        push_ef(&mut b, EF_UNIQUE_ID, &unique_id);
        push_ef(&mut b, EF_COOKIE, &cookie);
        let ad_len = b.len();
        let ct = c2s.seal(&[&b[..ad_len], &nonce], &[])?;
        let mut auth = Vec::with_capacity(4 + NONCE_LEN + ct.len());
        auth.extend_from_slice(&u16::try_from(NONCE_LEN).unwrap_or(0).to_be_bytes());
        auth.extend_from_slice(&u16::try_from(ct.len()).unwrap_or(0).to_be_bytes());
        auth.extend_from_slice(&nonce);
        auth.extend_from_slice(&ct);
        push_ef(&mut b, EF_AUTH, &auth);
        Ok(Self {
            bytes: b,
            origin,
            unique_id,
        })
    }

    /// Verifies a reply datagram to this request under the server-to-client key `s2c`.
    ///
    /// # Errors
    /// An [`NtpRefusal`] naming the first check that failed.
    pub fn verify(&self, s2c: &SivKey, buf: &[u8]) -> Result<Reply, NtpRefusal> {
        let hdr = buf.get(..HEADER_LEN).ok_or(NtpRefusal::Short)?;
        if hdr[0] & 0x07 != 4 {
            return Err(NtpRefusal::NotServer);
        }
        if (hdr[0] >> 3) & 0x07 != 4 {
            return Err(NtpRefusal::Version);
        }
        if hdr[24..32] != self.origin {
            return Err(NtpRefusal::Origin);
        }
        let efs = walk(buf, HEADER_LEN)?;
        let auth_at = efs.iter().position(|e| e.ty == EF_AUTH);
        let before = &efs[..auth_at.unwrap_or(efs.len())];
        let mut uids = before.iter().filter(|e| e.ty == EF_UNIQUE_ID);
        match (uids.next(), uids.next()) {
            (Some(u), None) if buf[u.body.clone()] == self.unique_id => {}
            _ => return Err(NtpRefusal::UniqueId),
        }
        let stratum = hdr[1];
        if stratum == 0 {
            let code: [u8; 4] = [hdr[12], hdr[13], hdr[14], hdr[15]];
            return Err(if &code == b"NTSN" {
                NtpRefusal::Nak
            } else {
                NtpRefusal::KissOfDeath(code)
            });
        }
        let auth_at = auth_at.ok_or(NtpRefusal::NoAuthenticator)?;
        if auth_at + 1 != efs.len() {
            return Err(NtpRefusal::NotLast);
        }
        let auth = &efs[auth_at];
        let body = &buf[auth.body.clone()];
        let field = |at: usize| {
            body.get(at..at + 2)
                .map(|b| usize::from(u16::from_be_bytes([b[0], b[1]])))
        };
        let (nl, cl) = (
            field(0).ok_or(NtpRefusal::ExtensionField)?,
            field(2).ok_or(NtpRefusal::ExtensionField)?,
        );
        if nl == 0 || nl > MAX_SERVER_NONCE || cl < TAG_LEN {
            return Err(NtpRefusal::ExtensionField);
        }
        let nonce = body.get(4..4 + nl).ok_or(NtpRefusal::ExtensionField)?;
        let ct_at = 4 + pad4(nl);
        let ct = body
            .get(ct_at..ct_at + cl)
            .ok_or(NtpRefusal::ExtensionField)?;
        let plain = s2c.open(&[&buf[..auth.start], nonce], ct)?;
        let mut cookies = Vec::new();
        for e in walk(&plain, 0)? {
            if e.ty == EF_COOKIE && cookies.len() < MAX_COOKIES {
                cookies.push(plain[e.body].to_vec());
            }
        }
        // authenticated from here on
        if hdr[0] >> 6 == 3 {
            return Err(NtpRefusal::Unsynchronized);
        }
        if !(1..=15).contains(&stratum) {
            return Err(NtpRefusal::Stratum);
        }
        let u32_at = |i: usize| u32::from_be_bytes([hdr[i], hdr[i + 1], hdr[i + 2], hdr[i + 3]]);
        let u64_at = |i: usize| (u64::from(u32_at(i)) << 32) | u64::from(u32_at(i + 4));
        let (root_delay_ns, root_dispersion_ns) = (short_to_ns(u32_at(4)), short_to_ns(u32_at(8)));
        if root_delay_ns >= MAX_ROOT_NS || root_dispersion_ns >= MAX_ROOT_NS {
            return Err(NtpRefusal::RootDistance);
        }
        let receive = ntp_to_unix_ns(u64_at(32)).ok_or(NtpRefusal::ServerTimes)?;
        let transmit = ntp_to_unix_ns(u64_at(40)).ok_or(NtpRefusal::ServerTimes)?;
        if transmit < receive {
            return Err(NtpRefusal::ServerTimes);
        }
        Ok(Reply {
            receive_unix_ns: receive,
            transmit_unix_ns: transmit,
            root_delay_ns,
            root_dispersion_ns,
            stratum,
            cookies,
        })
    }
}

/// A verified, authenticated reply.
#[derive(Clone, PartialEq, Eq)]
pub struct Reply {
    /// The server's receive time (T2), Unix ns.
    pub receive_unix_ns: i64,
    /// The server's transmit time (T3), Unix ns.
    pub transmit_unix_ns: i64,
    /// The server's root delay.
    pub root_delay_ns: u64,
    /// The server's root dispersion.
    pub root_dispersion_ns: u64,
    /// The server's stratum (1..=15).
    pub stratum: u8,
    /// The fresh cookies from the encrypted part (RFC 8915 §5.7); only these may be spent next.
    pub cookies: Vec<Vec<u8>>,
}

impl core::fmt::Debug for Reply {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Reply")
            .field("receive_unix_ns", &self.receive_unix_ns)
            .field("transmit_unix_ns", &self.transmit_unix_ns)
            .field("root_delay_ns", &self.root_delay_ns)
            .field("root_dispersion_ns", &self.root_dispersion_ns)
            .field("stratum", &self.stratum)
            .field("cookies", &self.cookies.len())
            .finish()
    }
}

/// One source's sample: the interval that holds true time at the local boottime of receipt (SEAM-06 §3.15.4 step 1).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Sample {
    /// Local `CLOCK_BOOTTIME` at receipt (T4), ns.
    pub boottime_ns: u64,
    /// Earliest possible true time at `boottime_ns`, Unix ns.
    pub lower_unix_ns: i64,
    /// Latest possible true time at `boottime_ns`, Unix ns.
    pub upper_unix_ns: i64,
}

impl Reply {
    /// The interval this reply gives at receipt, for a request sent at boottime `t1_ns` and answered at `t4_ns`,
    /// with the local clock's rate error bounded by `drift_ppm`.
    ///
    /// True time at receipt is at least the server's transmit time less its root distance
    /// (`λ = root_dispersion + root_delay / 2`), and at most that plus the round trip net of the server's hold time,
    /// widened by the local drift over the exchange: `[T3 − λ, T3 + ((T4 − T1) − (T3 − T2)) + drift + λ]`.
    ///
    /// # Errors
    /// `LocalClock` when `t4_ns < t1_ns`; `Range` on overflow.
    pub fn sample(&self, t1_ns: u64, t4_ns: u64, drift_ppm: u32) -> Result<Sample, NtpRefusal> {
        let elapsed = t4_ns.checked_sub(t1_ns).ok_or(NtpRefusal::LocalClock)?;
        let hold = u64::try_from(self.transmit_unix_ns - self.receive_unix_ns)
            .map_err(|_| NtpRefusal::ServerTimes)?;
        let rtt = elapsed.saturating_sub(hold);
        let drift = u64::try_from(u128::from(elapsed) * u128::from(drift_ppm) / 1_000_000)
            .map_err(|_| NtpRefusal::Range)?;
        let lambda = self.root_dispersion_ns + self.root_delay_ns / 2;
        let to_i64 = |v: u64| i64::try_from(v).map_err(|_| NtpRefusal::Range);
        let lower = self
            .transmit_unix_ns
            .checked_sub(to_i64(lambda)?)
            .ok_or(NtpRefusal::Range)?;
        let widen = rtt
            .checked_add(drift)
            .and_then(|v| v.checked_add(lambda))
            .ok_or(NtpRefusal::Range)?;
        let upper = self
            .transmit_unix_ns
            .checked_add(to_i64(widen)?)
            .ok_or(NtpRefusal::Range)?;
        Ok(Sample {
            boottime_ns: t4_ns,
            lower_unix_ns: lower,
            upper_unix_ns: upper,
        })
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    pub(crate) const C2S: [u8; 32] = [0x11; 32];
    pub(crate) const S2C: [u8; 32] = [0x22; 32];
    // 2026-11-10T00:00:00Z = Unix 1_794_268_800 s; NTP seconds = + 2_208_988_800 (era 0, top bit set)
    pub(crate) const T2_NTP_SECS: u64 = 1_794_268_800 + 2_208_988_800;

    /// What a server does with a client request (RFC 8915 §5.7): the reply echoes the transmit value as origin and
    /// the unique identifier, and encrypts fresh cookies under the server-to-client key with a server nonce.
    pub(crate) struct Reply1 {
        pub(crate) li: u8,
        pub(crate) stratum: u8,
        pub(crate) refid: [u8; 4],
        pub(crate) root_delay: u32,
        pub(crate) root_disp: u32,
        pub(crate) t2: u64,
        pub(crate) t3: u64,
        pub(crate) cookies: Vec<Vec<u8>>,
        pub(crate) authenticate: bool,
    }

    impl Default for Reply1 {
        fn default() -> Self {
            Self {
                li: 0,
                stratum: 2,
                refid: *b"GPS\0",
                root_delay: 1 << 12, // 62.5 ms
                root_disp: 1 << 10,  // ~15.6 ms
                t2: T2_NTP_SECS << 32,
                t3: (T2_NTP_SECS << 32) | (1 << 22), // + ~0.98 ms
                cookies: vec![b"fresh-cookie-001".to_vec()],
                authenticate: true,
            }
        }
    }

    pub(crate) fn serve(req: &[u8], r: &Reply1, s2c: &SivKey) -> Vec<u8> {
        let mut b = vec![0u8; HEADER_LEN];
        b[0] = (r.li << 6) | (4 << 3) | 4;
        b[1] = r.stratum;
        b[4..8].copy_from_slice(&r.root_delay.to_be_bytes());
        b[8..12].copy_from_slice(&r.root_disp.to_be_bytes());
        b[12..16].copy_from_slice(&r.refid);
        b[24..32].copy_from_slice(&req[40..48]);
        b[32..40].copy_from_slice(&r.t2.to_be_bytes());
        b[40..48].copy_from_slice(&r.t3.to_be_bytes());
        // copy the request's unique identifier EF verbatim
        let efs = walk(req, HEADER_LEN).unwrap();
        let uid = efs.iter().find(|e| e.ty == EF_UNIQUE_ID).unwrap();
        b.extend_from_slice(&req[uid.start..uid.body.end]);
        if r.authenticate {
            let mut plain = Vec::new();
            for c in &r.cookies {
                push_ef(&mut plain, EF_COOKIE, c);
            }
            let nonce = [0x5a; 16];
            let ct = s2c.seal(&[&b, &nonce], &plain).unwrap();
            let mut auth = Vec::new();
            auth.extend_from_slice(&16u16.to_be_bytes());
            auth.extend_from_slice(&u16::try_from(ct.len()).unwrap().to_be_bytes());
            auth.extend_from_slice(&nonce);
            auth.extend_from_slice(&ct);
            auth.resize(pad4(auth.len()), 0);
            push_ef(&mut b, EF_AUTH, &auth);
        }
        b
    }

    pub(crate) fn req() -> Request {
        Request::with_values(
            &SivKey::new(C2S),
            b"the-cookie".to_vec(),
            [7; 8],
            [9; 32],
            [3; 16],
        )
        .unwrap()
    }

    #[test]
    fn the_request_is_authenticated_under_c2s() {
        let r = req();
        assert_eq!(r.bytes[0], 0x23);
        assert_eq!(&r.bytes[40..48], &[7; 8]);
        assert!(
            r.bytes[..40].iter().skip(1).all(|b| *b == 0),
            "no local time leaves the node"
        );
        let efs = walk(&r.bytes, HEADER_LEN).unwrap();
        assert_eq!(
            efs.iter().map(|e| e.ty).collect::<Vec<_>>(),
            [EF_UNIQUE_ID, EF_COOKIE, EF_AUTH]
        );
        // the server side opens it under the same key (RFC 8915 §5.6 associated data = everything before the EF)
        let auth = &efs[2];
        let body = &r.bytes[auth.body.clone()];
        assert_eq!(&body[..4], &[0, 16, 0, 16]);
        SivKey::new(C2S)
            .open(&[&r.bytes[..auth.start], &body[4..20]], &body[20..36])
            .unwrap();
        assert!(
            SivKey::new(S2C)
                .open(&[&r.bytes[..auth.start], &body[4..20]], &body[20..36])
                .is_err()
        );
        assert_eq!(
            Request::with_values(&SivKey::new(C2S), vec![], [0; 8], [0; 32], [0; 16]).unwrap_err(),
            NtpRefusal::Cookie
        );
        assert!(Request::new(&SivKey::new(C2S), b"c".to_vec()).is_ok());
    }

    #[test]
    fn allow_an_authenticated_reply_and_its_sample() {
        let r = req();
        let reply = r
            .verify(
                &SivKey::new(S2C),
                &serve(&r.bytes, &Reply1::default(), &SivKey::new(S2C)),
            )
            .unwrap();
        // a cookie EF body is taken whole (RFC 7822 pads it to 4); server cookies are 4-aligned, as this one
        assert_eq!(reply.cookies, vec![b"fresh-cookie-001".to_vec()]);
        assert_eq!(reply.stratum, 2);
        assert_eq!(reply.receive_unix_ns, 1_794_268_800_000_000_000);
        assert_eq!(reply.transmit_unix_ns, 1_794_268_800_000_976_562);
        assert_eq!(reply.root_delay_ns, 62_500_000);
        assert_eq!(reply.root_dispersion_ns, 15_625_000);
        // sent at boottime 10 s, received 40 ms later; 100 ppm drift
        let s = reply.sample(10_000_000_000, 10_040_000_000, 100).unwrap();
        let lambda = 15_625_000 + 31_250_000;
        assert_eq!(s.boottime_ns, 10_040_000_000);
        assert_eq!(s.lower_unix_ns, reply.transmit_unix_ns - lambda);
        // rtt = 40 ms − 976_562 ns hold; drift = 4 µs
        assert_eq!(
            s.upper_unix_ns,
            reply.transmit_unix_ns + (40_000_000 - 976_562) + 4_000 + lambda
        );
        assert_eq!(reply.sample(2, 1, 100).unwrap_err(), NtpRefusal::LocalClock);
    }

    #[test]
    fn deny_a_tampered_reply() {
        let r = req();
        let s2c = SivKey::new(S2C);
        let good = serve(&r.bytes, &Reply1::default(), &s2c);
        // any bit of the header's time fields or the authenticated part flipped: refused, never a different time
        for i in [1usize, 4, 8, 12, 32, 39, 40, 47] {
            let mut b = good.clone();
            b[i] ^= 0x01;
            assert_eq!(
                r.verify(&s2c, &b).unwrap_err(),
                NtpRefusal::Authentication,
                "byte {i}"
            );
        }
        let n = good.len();
        let mut b = good.clone();
        b[n - 1] ^= 0x80; // the tag/ciphertext
        assert_eq!(r.verify(&s2c, &b).unwrap_err(), NtpRefusal::Authentication);
        // the wrong key (another session's s2c, or the c2s key)
        assert_eq!(
            r.verify(&SivKey::new(C2S), &good).unwrap_err(),
            NtpRefusal::Authentication
        );
        // no authenticator at all
        let bare = serve(
            &r.bytes,
            &Reply1 {
                authenticate: false,
                ..Reply1::default()
            },
            &s2c,
        );
        assert_eq!(
            r.verify(&s2c, &bare).unwrap_err(),
            NtpRefusal::NoAuthenticator
        );
        // bytes after the authenticator
        let mut t = good.clone();
        t.extend_from_slice(&[0xab, 0xcd, 0, 16, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
        assert_eq!(r.verify(&s2c, &t).unwrap_err(), NtpRefusal::NotLast);
        t.truncate(good.len() + 3);
        assert_eq!(r.verify(&s2c, &t).unwrap_err(), NtpRefusal::ExtensionField);
    }

    #[test]
    fn deny_a_replayed_or_foreign_reply() {
        let s2c = SivKey::new(S2C);
        let first = req();
        let old = serve(&first.bytes, &Reply1::default(), &s2c);
        // the same reply offered to a later request: the origin timestamp no longer matches
        let second =
            Request::with_values(&SivKey::new(C2S), b"c2".to_vec(), [8; 8], [9; 32], [3; 16])
                .unwrap();
        assert_eq!(second.verify(&s2c, &old).unwrap_err(), NtpRefusal::Origin);
        // same origin, other unique identifier
        let third =
            Request::with_values(&SivKey::new(C2S), b"c3".to_vec(), [7; 8], [1; 32], [3; 16])
                .unwrap();
        assert_eq!(third.verify(&s2c, &old).unwrap_err(), NtpRefusal::UniqueId);
        // not a server reply, wrong version, too short
        let mut b = old.clone();
        b[0] = (b[0] & !7) | 3;
        assert_eq!(first.verify(&s2c, &b).unwrap_err(), NtpRefusal::NotServer);
        let mut b = old.clone();
        b[0] = (b[0] & !0x38) | (3 << 3);
        assert_eq!(first.verify(&s2c, &b).unwrap_err(), NtpRefusal::Version);
        assert_eq!(
            first.verify(&s2c, &old[..47]).unwrap_err(),
            NtpRefusal::Short
        );
    }

    #[test]
    fn deny_kiss_of_death_and_unusable_servers() {
        let r = req();
        let s2c = SivKey::new(S2C);
        let kod = |code: &[u8; 4]| {
            serve(
                &r.bytes,
                &Reply1 {
                    stratum: 0,
                    refid: *code,
                    authenticate: false,
                    ..Reply1::default()
                },
                &s2c,
            )
        };
        assert_eq!(r.verify(&s2c, &kod(b"NTSN")).unwrap_err(), NtpRefusal::Nak);
        assert_eq!(
            r.verify(&s2c, &kod(b"RATE")).unwrap_err(),
            NtpRefusal::KissOfDeath(*b"RATE")
        );
        let v = |r1: Reply1| r.verify(&s2c, &serve(&r.bytes, &r1, &s2c)).unwrap_err();
        assert_eq!(
            v(Reply1 {
                li: 3,
                ..Reply1::default()
            }),
            NtpRefusal::Unsynchronized
        );
        assert_eq!(
            v(Reply1 {
                stratum: 16,
                ..Reply1::default()
            }),
            NtpRefusal::Stratum
        );
        assert_eq!(
            v(Reply1 {
                root_disp: 16 << 16,
                ..Reply1::default()
            }),
            NtpRefusal::RootDistance
        );
        assert_eq!(
            v(Reply1 {
                root_delay: u32::MAX,
                ..Reply1::default()
            }),
            NtpRefusal::RootDistance
        );
        assert_eq!(
            v(Reply1 {
                t3: (T2_NTP_SECS - 1) << 32,
                ..Reply1::default()
            }),
            NtpRefusal::ServerTimes
        );
        assert_eq!(
            v(Reply1 {
                t2: 0,
                ..Reply1::default()
            }),
            NtpRefusal::ServerTimes
        );
    }

    #[test]
    fn ntp_eras_need_no_local_clock() {
        assert_eq!(ntp_to_unix_ns(0), None);
        assert_eq!(ntp_to_unix_ns(2_208_988_800u64 << 32), Some(0));
        // 2036-02-07T06:28:16Z is NTP second 0 of era 1
        assert_eq!(ntp_to_unix_ns(1), Some(2_085_978_496_000_000_000));
        assert_eq!(
            ntp_to_unix_ns((T2_NTP_SECS << 32) | 0x8000_0000),
            Some(1_794_268_800_500_000_000)
        );
    }
}
