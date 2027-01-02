#![forbid(unsafe_code)]
//! No browser, local bridge or second TLS session. BoringSSL plugs into Quinn.
use anyhow::{Context, Result, ensure};
use boring::{
    asn1::Asn1Time,
    pkey::Id,
    ssl::{
        CertificateCompressionAlgorithm, CertificateCompressor, NameType, SslAlert,
        SslContextBuilder, SslMethod, SslRef, SslVerifyError, SslVerifyMode,
    },
    x509::{X509, X509Ref},
};
use bytes::Bytes;
use parking_lot::Mutex;
use quinn_boring::SessionCache;
use rustls::{
    client::{WebPkiServerVerifier, danger::ServerCertVerifier, verify_server_name},
    pki_types::{CertificateDer, DnsName, ServerName, UnixTime},
    server::ParsedCertificate,
};
use std::{collections::VecDeque, fs::File, io, path::Path, sync::Arc};

fn main() -> Result<()> {
    braidpath::run_cli(client)
}

struct Brotli;
impl CertificateCompressor for Brotli {
    const ALGORITHM: CertificateCompressionAlgorithm = CertificateCompressionAlgorithm::BROTLI;
    const CAN_DECOMPRESS: bool = true;
    const CAN_COMPRESS: bool = false;

    fn decompress<W: io::Write>(&self, input: &[u8], output: &mut W) -> io::Result<()> {
        brotli_decompressor::BrotliDecompress(&mut &input[..], output)
    }
}

#[derive(Clone)]
enum Trust {
    Chain(Arc<WebPkiServerVerifier>),
    Pinned(CertificateDer<'static>),
}

impl Trust {
    fn roots(roots: rustls::RootCertStore) -> Result<Self> {
        let verifier = WebPkiServerVerifier::builder_with_provider(
            Arc::new(roots),
            Arc::new(rustls::crypto::ring::default_provider()),
        )
        .build()?;
        Ok(Self::Chain(verifier))
    }

    fn new(name: &ServerName<'_>, ca: Option<&Path>) -> Result<Self> {
        let Some(file) = ca else {
            return Self::roots(webpki_roots::TLS_SERVER_ROOTS.iter().cloned().collect());
        };
        let mut reader = io::BufReader::new(File::open(file)?);
        let mut roots = rustls::RootCertStore::empty();
        let mut pin = None;
        for cert in rustls_pemfile::certs(&mut reader) {
            let der = cert?;
            let (rest, parsed) = x509_parser::parse_x509_certificate(&der)
                .map_err(|_| anyhow::anyhow!("invalid WebTransport certificate"))?;
            ensure!(rest.is_empty(), "trailing data in WebTransport certificate");
            // Trust anchors are explicit. Never promote a pinned leaf into an issuer.
            if parsed.basic_constraints()?.is_some_and(|bc| bc.value.ca) {
                roots.add(der)?;
            } else {
                ensure!(
                    pin.is_none(),
                    "expected a single short-lived leaf certificate"
                );
                pin = Some(der);
            }
        }
        let Some(der) = pin else {
            ensure!(!roots.is_empty(), "missing WebTransport certificate");
            return Self::roots(roots);
        };
        ensure!(
            roots.is_empty(),
            "cannot mix a leaf pin with CA certificates"
        );
        verify_server_name(&ParsedCertificate::try_from(&der)?, name)?;
        let leaf = X509::from_der(&der)?;
        ensure!(
            matches!(leaf.public_key()?.id(), Id::EC | Id::ED25519),
            "expected an EC or Ed25519 leaf"
        );
        let span = leaf.not_before().diff(leaf.not_after())?;
        ensure!(
            (1..=14 * 86400).contains(&(i64::from(span.days) * 86400 + i64::from(span.secs))),
            "WebTransport leaf validity must not exceed 14 days"
        );
        Self::check_time(&leaf)?;
        Ok(Self::Pinned(der))
    }

    fn check_time(leaf: &X509Ref) -> Result<()> {
        let now = Asn1Time::days_from_now(0)?;
        ensure!(
            !leaf.not_before().compare(&now)?.is_gt() && leaf.not_after().compare(&now)?.is_gt(),
            "WebTransport leaf is outside its validity period"
        );
        Ok(())
    }

    fn verify(&self, ssl: &SslRef, expected: Option<&ServerName<'_>>) -> Result<()> {
        let sni = ssl.servername(NameType::HOST_NAME).context("missing SNI")?;
        // BoringSSL stores the requested client-side SNI before the handshake.
        // Mesh bootstrap and node names use the same CA but distinct SANs.
        let name = ServerName::DnsName(DnsName::try_from(sni)?);
        if let Some(expected) = expected {
            ensure!(&name == expected, "unexpected server name");
        }
        let chain = ssl.peer_cert_chain().context("missing peer certificate")?;
        let mut certs = chain.iter();
        let leaf = certs.next().context("empty certificate chain")?;
        let der = leaf.to_der()?;
        match self {
            Self::Chain(verifier) => {
                let issuers = certs
                    .map(|x| x.to_der().map(CertificateDer::from))
                    .collect::<Result<Vec<_>, _>>()?;
                verifier.verify_server_cert(
                    &CertificateDer::from(der),
                    &issuers,
                    &name,
                    &[],
                    UnixTime::now(),
                )?;
            }
            Self::Pinned(pin) => {
                // Match the exact DER, including the SAN and validity checked at startup.
                // BoringSSL also invokes this callback when resuming a ticket.
                ensure!(pin.as_ref() == der, "server certificate changed");
                Self::check_time(leaf)?;
            }
        }
        Ok(())
    }
}

// Tickets are keyed by server name. Both traffic classes can have eight parallel
// paths. Consume each ticket on checkout, even if the actual dial fails
// (RFC 8446 Appendix C.4). No tickets are persisted.
#[derive(Default)]
struct Tickets {
    cache: Arc<Mutex<VecDeque<(Bytes, Bytes)>>>,
    probe: bool,
}
impl Tickets {
    fn probe(&self) -> Self {
        Self {
            cache: self.cache.clone(),
            probe: true,
        }
    }
}

impl SessionCache for Tickets {
    fn get(&self, key: Bytes) -> Option<Bytes> {
        // A backup may replenish the pool if it connects first, but
        // only primary attempts can consume another single-use ticket.
        if self.probe {
            return None;
        }
        let mut tickets = self.cache.lock();
        let index = tickets.iter().rposition(|(name, _)| *name == key)?;
        tickets.remove(index).map(|(_, ticket)| ticket)
    }

    fn put(&self, key: Bytes, value: Bytes) {
        let mut tickets = self.cache.lock();
        if tickets.len() == 16 {
            tickets.pop_front();
        }
        tickets.push_back((key, value));
    }

    fn remove(&self, _key: Bytes) {
        // A rejected ticket was consumed by get. Do not evict a sibling's ticket.
    }

    fn clear(&self) {
        self.cache.lock().clear();
    }
}

fn configure(
    tuning: &mut quinn::TransportConfig,
    endpoint: &mut quinn::EndpointConfig,
    streams: bool,
) -> Result<()> {
    const INITIAL: u16 = 1250;
    const PAYLOAD: u16 = 1500 - 20 - 8;
    // Start PMTU discovery with a probe that fits a 1500-byte IPv4 path.
    // Raising the packet size still requires the peer to acknowledge it.
    let mut discovery = quinn::MtuDiscoveryConfig::default();
    discovery.upper_bound(2 * PAYLOAD - INITIAL);
    tuning
        .max_concurrent_bidi_streams(100u32.into())
        // Include the three HTTP/3 control and QPACK streams.
        .max_concurrent_uni_streams(1027u32.into())
        .stream_receive_window((6u32 << 20).into())
        .receive_window((15u32 << 20).into())
        .max_idle_timeout(Some(std::time::Duration::from_secs(30).try_into()?))
        .initial_mtu(INITIAL)
        .mtu_discovery_config(Some(discovery))
        .ack_frequency_config(None)
        .ack_decimation(streams);
    endpoint
        .max_udp_payload_size(PAYLOAD)?
        .grease_quic_bit(false)
        .supported_versions(vec![1]);
    Ok(())
}

fn client(policy: braidpath::WebTransportTrust<'_>) -> Result<braidpath::WebTransportProfile> {
    use braidpath::WebTransportTrust::*;
    let (name, trust) = match policy {
        Origin { name: domain, ca } => {
            let name = ServerName::DnsName(DnsName::try_from(domain)?.to_owned());
            ensure!(
                !domain.contains('_') && !domain.ends_with('.'),
                "invalid DNS host name"
            );
            let trust = Trust::new(&name, ca)?;
            (Some(name), trust)
        }
        Authority(roots) => (None, Trust::roots(roots)?),
    };
    let build = |tickets| -> Result<Arc<dyn quinn::crypto::ClientConfig>> {
        let name = name.clone();
        let trust = trust.clone();
        let mut builder = SslContextBuilder::new(SslMethod::tls())?;
        builder.set_custom_verify_callback(SslVerifyMode::PEER, move |ssl| {
            trust
                .verify(ssl, name.as_ref())
                .map_err(|_| SslVerifyError::Invalid(SslAlert::BAD_CERTIFICATE))
        });
        builder.set_permute_extensions(true);
        builder.add_certificate_compression_algorithm(Brotli)?;
        let mut config = quinn_boring::ClientConfig::from_builder(builder)?;
        config.set_session_cache(Arc::new(tickets));
        config.set_alpn(&[b"h3".to_vec()])?;
        Ok(Arc::new(config))
    };
    let tickets = Tickets::default();
    let probe = tickets.probe();
    Ok(braidpath::WebTransportProfile {
        crypto: build(tickets)?,
        probe_crypto: build(probe)?,
        configure,
    })
}

#[cfg(test)]
#[path = "../transport.rs"]
mod transport;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn siblings_never_reuse_or_evict_each_others_tickets() {
        let cache = Tickets::default();
        let host = Bytes::from_static(b"gateway.test");
        let a = Bytes::from_static(b"ticket A");
        let b = Bytes::from_static(b"ticket B");
        cache.put(host.clone(), a.clone());
        let probe = cache.probe();
        assert_eq!(probe.get(host.clone()), None);
        probe.put(host.clone(), b.clone());
        assert_eq!(probe.get(host.clone()), None);
        assert_eq!(cache.get(Bytes::from_static(b"other.test")), None);
        assert_eq!(cache.get(host.clone()), Some(b));
        cache.remove(host.clone());
        assert_eq!(cache.get(host.clone()), Some(a));
        assert_eq!(cache.get(host), None);
    }

    #[test]
    fn private_leaf_dates_must_still_be_valid() -> Result<()> {
        let mut leaf = X509::builder()?;
        leaf.set_not_before(Asn1Time::from_unix(1)?.as_ref())?;
        leaf.set_not_after(Asn1Time::from_unix(2)?.as_ref())?;
        ensure!(
            Trust::check_time(&leaf.build()).is_err(),
            "expired leaf accepted"
        );
        let mut leaf = X509::builder()?;
        leaf.set_not_before(Asn1Time::days_from_now(1)?.as_ref())?;
        leaf.set_not_after(Asn1Time::days_from_now(2)?.as_ref())?;
        ensure!(
            Trust::check_time(&leaf.build()).is_err(),
            "future leaf accepted"
        );
        Ok(())
    }
}
