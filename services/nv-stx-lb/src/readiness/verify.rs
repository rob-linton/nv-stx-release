//! The client-certificate verifier of `lb.readiness` (SEAM-13 §3.15 "Readiness-probe peers", INV-ID-48; nv-stx7's
//! SEAM-13 ruling for S5.8 slice 4). It is built only for `lb.readiness` (0x0012): no other listener takes it, so no
//! other listener accepts a frontend-plane certificate.
//!
//! [`judge`] is the whole rule, in one place:
//! 1. the chain verifies to the trust bundle's `frontend` plane anchors only (never the `svc` or `kms` planes), with
//!    the clientAuth EKU, every certificate valid at the handshake time;
//! 2. its identity URI parses (nv-stx-identity's `names` parser) and names role `frontend`;
//! 3. a `dev-*` leaf only when the lb's own trust domain is `dev-*` (INV-ID-17);
//! 4. (S5.8 slice 6, nv-stx7's SEAM-13 ruling) its qualifier (`frontend/q/<ingress-group-id>`) parses as an
//!    `IngressGroupId` equal to this lb's own ingress group (`[readiness] ingress_group`): a certificate with no
//!    qualifier, one that is not a canonical `ig_` ID, or another group's is refused.

use nv_stx_identity::evidence::IdCode;
use nv_stx_identity::names::{LeafUsage, VerifiedLeaf, is_dev_trust_domain};
use nv_stx_identity::trust::{Plane, VerifiedTrustBundle};
use nv_stx_types::ServiceRole;
use nv_stx_types::id::IngressGroupId;
use rustls::client::danger::HandshakeSignatureValid;
use rustls::crypto::{WebPkiSupportedAlgorithms, verify_tls13_signature};
use rustls::pki_types::{CertificateDer, UnixTime};
use rustls::server::danger::{ClientCertVerified, ClientCertVerifier};
use rustls::{CertificateError, DigitallySignedStruct, DistinguishedName, Error, SignatureScheme};

/// The `lb.readiness` client verifier.
#[derive(Debug)]
pub(crate) struct FrontendProbeVerifier {
    anchors: Vec<CertificateDer<'static>>,
    own_dev: bool,
    ingress_group: IngressGroupId,
    algs: WebPkiSupportedAlgorithms,
}

impl FrontendProbeVerifier {
    /// A verifier over `bundle`'s `frontend` plane, for an lb in trust domain `own_trust_domain` serving ingress group
    /// `ingress_group`.
    ///
    /// # Errors
    /// `ID_CERT_CHAIN_INVALID` when the bundle has no usable `frontend` anchor (none, all retired, or unreadable).
    pub(crate) fn new(
        bundle: &VerifiedTrustBundle,
        own_trust_domain: &str,
        ingress_group: IngressGroupId,
    ) -> Result<FrontendProbeVerifier, IdCode> {
        // SEAM-13 INV-ID-48: the frontend plane only; plane_anchors refuses an empty or unreadable plane
        bundle.plane_anchors(Plane::Frontend)?;
        let anchors = bundle
            .plane_anchor_certs(Plane::Frontend)
            .into_iter()
            .map(CertificateDer::from)
            .collect();
        Ok(FrontendProbeVerifier {
            anchors,
            own_dev: is_dev_trust_domain(own_trust_domain),
            ingress_group,
            algs: rustls::crypto::aws_lc_rs::default_provider().signature_verification_algorithms,
        })
    }
}

/// The `lb.readiness` client rule on `chain` (leaf first) at `now` (see the module documentation).
///
/// # Errors
/// `ID_CERT_CHAIN_INVALID` (another plane, no clientAuth, a bad chain or URI), `ID_CERT_EXPIRED`, `ID_TIME_UNTRUSTED`,
/// `ID_TRUST_DOMAIN_MISMATCH` (a `dev-*` leaf at a production lb), `ID_ROLE_MISMATCH` (another role, or a qualifier
/// that is absent, not an `IngressGroupId` or not `ingress_group`).
pub(crate) fn judge(
    chain: &[CertificateDer<'_>],
    anchors: &[CertificateDer<'_>],
    own_dev: bool,
    ingress_group: IngressGroupId,
    now: UnixTime,
) -> Result<(), IdCode> {
    // SEAM-13 INV-ID-48: chained to a frontend-plane anchor, EKU clientAuth, valid now
    let leaf = VerifiedLeaf::verify(chain, anchors, now, LeafUsage::ClientAuth)?;
    let uri = leaf.uri();
    // SEAM-13 INV-ID-17: a development credential only at a development lb
    if uri.is_dev() && !own_dev {
        return Err(IdCode::TrustDomainMismatch);
    }
    // SEAM-13 INV-ID-48: role frontend only
    if uri.role() != ServiceRole::Frontend {
        return Err(IdCode::RoleMismatch);
    }
    // SEAM-13 INV-ID-48: the qualifier names this lb's ingress group, compared as parsed IngressGroupIds (no prefix
    // match, no case folding, no raw text compare); no qualifier or one that does not parse is refused
    // TODO(S5.8 reconciler): `ingress_group` comes from `[readiness]` config until the reconciler sources it from the
    // 0x0B ingress-group record
    let qualifier = uri
        .qualifier()
        .and_then(|q| IngressGroupId::parse_text(q).ok());
    if qualifier != Some(ingress_group) {
        return Err(IdCode::RoleMismatch);
    }
    Ok(())
}

impl ClientCertVerifier for FrontendProbeVerifier {
    fn root_hint_subjects(&self) -> &[DistinguishedName] {
        &[]
    }

    fn client_auth_mandatory(&self) -> bool {
        true
    }

    fn verify_client_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        now: UnixTime,
    ) -> Result<ClientCertVerified, Error> {
        let mut chain = Vec::with_capacity(intermediates.len().saturating_add(1));
        chain.push(end_entity.clone());
        chain.extend(intermediates.iter().cloned());
        match judge(&chain, &self.anchors, self.own_dev, self.ingress_group, now) {
            Ok(()) => Ok(ClientCertVerified::assertion()),
            Err(code) => {
                tracing::debug!(
                    listener = super::LB_READINESS_NAME,
                    err.code = code.as_str(),
                    "probe client certificate refused"
                );
                Err(Error::InvalidCertificate(match code {
                    IdCode::CertExpired => CertificateError::Expired,
                    IdCode::TimeUntrusted => CertificateError::NotValidYet,
                    IdCode::CertChainInvalid => CertificateError::UnknownIssuer,
                    _ => CertificateError::ApplicationVerificationFailure,
                }))
            }
        }
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        // SEAM-13 INV-ID-30: tls.service is TLS 1.3 only
        Err(Error::General("tls.service is TLS 1.3 only".into()))
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        if dss.scheme != SignatureScheme::ECDSA_NISTP256_SHA256 {
            return Err(Error::PeerMisbehaved(
                rustls::PeerMisbehaved::SignedHandshakeWithUnadvertisedSigScheme,
            ));
        }
        verify_tls13_signature(message, cert, dss, &self.algs)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        vec![SignatureScheme::ECDSA_NISTP256_SHA256]
    }
}
