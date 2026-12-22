//! The IP families that an iroh endpoint uses.
//!
//! By default, iroh binds an IPv4 socket and an IPv6 socket. An endpoint
//! that is bound to one family only has no socket for the other family.
//! Thus it does not learn, advertise or send to addresses of the other
//! family. This keeps the other family out of QAD, the portmapper and the
//! direct addresses of peers. The endpoint dials relays over TCP outside
//! those sockets, so the resolver is also narrowed: it returns no results
//! for lookups of the other family.
//!
//! [`bind`] binds the endpoint to the addresses that `--bind` gives. For
//! IPv6 only, it also turns port mapping off, because UPnP, PCP and NAT-PMP
//! map IPv4 ports only. Before the egress dials, [`reachable`] drops the
//! peer addresses of a family that has no socket on the endpoint.
//!
//! [`bind`] also sets the CA roots for the TLS that iroh uses with relays,
//! pkarr servers and DNS-over-HTTPS resolvers. `lotusd` gives it the store
//! of the host (`CaTlsConfig::system()`, the `platform-verifier` feature of
//! iroh), never a compiled-in snapshot. Thus when the OS distrusts a root,
//! lotusd distrusts it too, without a rebuild.
//!
//! The two functions are in one module because a custom resolver replaces
//! the resolver that iroh builds from those roots. The narrowed resolver
//! must get the same config. If it does not, its DNS-over-HTTPS falls back
//! to webpki-roots with no error.

use std::{
    future::Future,
    io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    pin::Pin,
};

use iroh::{
    Endpoint, EndpointAddr, TransportAddr,
    dns::{BoxIter, DNS_TIMEOUT, DnsError, DnsResolver, Resolver, TxtRecordData},
    endpoint::{Builder, InvalidSocketAddr, PortmapperConfig},
    tls::{CaTlsConfig, default_provider},
};

/// The reason that `bind` refused a builder.
#[derive(Debug, thiserror::Error)]
pub enum BindError {
    /// Two `addrs` are of the same family.
    #[error(transparent)]
    Addr(InvalidSocketAddr),
    /// The CA roots could not be loaded for the resolver.
    #[error("loading the CA roots the resolver trusts")]
    CaRoots(#[source] io::Error),
}

/// The IP families an endpoint has sockets bound for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IpFamily {
    Dual,
    Ipv6,
    Ipv4,
}

/// Bind returns `builder` with these changes:
///  - It trusts `ca_tls` for its TLS connections to relays, pkarr servers
///    and DNS-over-HTTPS resolvers.
///  - It binds to exactly `addrs`, in place of the iroh defaults `0.0.0.0:0`
///    and `[::]:0`.
///  - It does not use a family that is not in `addrs`.
///
/// If `addrs` is empty, the sockets do not change.
///
/// Fails if two addresses are of the same family: iroh routes each family
/// through one socket.
pub fn bind(
    builder: Builder,
    ca_tls: CaTlsConfig,
    addrs: &[SocketAddr],
) -> Result<Builder, BindError> {
    let builder = builder.ca_tls_config(ca_tls.clone());
    let Some(family) = IpFamily::of_addrs(addrs) else {
        return Ok(builder);
    };
    let builder = addrs
        .iter()
        .try_fold(builder.clear_ip_transports(), |builder, addr| {
            builder.bind_addr(*addr)
        })
        .map_err(BindError::Addr)?;
    let narrowed = |builder: Builder| {
        // A custom resolver replaces the resolver that iroh builds from
        // `ca_tls_config`, and its roots too. Without these roots, the
        // DNS-over-HTTPS of the narrowed resolver trusts webpki-roots instead.
        let tls = ca_tls
            .client_config(default_provider())
            .map_err(BindError::CaRoots)?;
        let inner = DnsResolver::builder()
            .with_system_defaults()
            .tls_client_config(tls)
            .build();
        Ok(builder.dns_resolver(DnsResolver::custom(OneFamily { inner, family })))
    };
    match family {
        IpFamily::Dual => Ok(builder),
        // UPnP, PCP and NAT-PMP map IPv4 ports only.
        IpFamily::Ipv6 => {
            narrowed(builder).map(|b| b.portmapper_config(PortmapperConfig::Disabled))
        }
        IpFamily::Ipv4 => narrowed(builder),
    }
}

impl IpFamily {
    /// OfAddrs returns the families of `addrs`, or `None` if `addrs` is empty.
    fn of_addrs(addrs: &[SocketAddr]) -> Option<Self> {
        match (
            addrs.iter().any(SocketAddr::is_ipv4),
            addrs.iter().any(SocketAddr::is_ipv6),
        ) {
            (true, true) => Some(IpFamily::Dual),
            (false, true) => Some(IpFamily::Ipv6),
            (true, false) => Some(IpFamily::Ipv4),
            (false, false) => None,
        }
    }

    /// Of returns the family that `endpoint` has bound IP sockets for, or
    /// `None` if `endpoint` has no IP sockets.
    pub fn of(endpoint: &Endpoint) -> Option<Self> {
        Self::of_addrs(&endpoint.bound_sockets())
    }

    /// Admits reports whether this family covers `ip`.
    pub fn admits(self, ip: IpAddr) -> bool {
        match self {
            IpFamily::Dual => true,
            IpFamily::Ipv6 => ip.to_canonical().is_ipv6(),
            IpFamily::Ipv4 => ip.to_canonical().is_ipv4(),
        }
    }
}

/// Reachable returns `addr` without the IP addresses whose family has no
/// socket on `endpoint`. Thus the endpoint never dials an address that it
/// cannot reach, if a node of another family wrote the listing. Relay and
/// custom transports are kept. If `endpoint` has no IP sockets, all
/// addresses are kept.
pub fn reachable(endpoint: &Endpoint, mut addr: EndpointAddr) -> EndpointAddr {
    if let Some(family) = IpFamily::of(endpoint) {
        addr.addrs.retain(|transport| match transport {
            TransportAddr::Ip(ip) => family.admits(ip.ip()),
            _ => true,
        });
    }
    addr
}

/// A resolver that returns addresses of one family only. It uses `inner`
/// for all other lookups.
#[derive(Debug)]
struct OneFamily {
    inner: DnsResolver,
    family: IpFamily,
}

type BoxFuture<T> = Pin<Box<dyn Future<Output = T> + Send + 'static>>;

impl OneFamily {
    /// Lookup resolves `host` through `inner` if this family includes the
    /// record type. Otherwise it returns no results.
    fn lookup<A, F>(
        &self,
        wanted: bool,
        lookup: impl FnOnce(DnsResolver) -> F + Send + 'static,
    ) -> BoxFuture<Result<BoxIter<A>, DnsError>>
    where
        A: Send + 'static,
        F: Future<Output = Result<Vec<A>, DnsError>> + Send + 'static,
    {
        let inner = self.inner.clone();
        Box::pin(async move {
            let found = if wanted {
                lookup(inner).await?
            } else {
                Vec::new()
            };
            Ok(Box::new(found.into_iter()) as BoxIter<A>)
        })
    }
}

impl Resolver for OneFamily {
    fn lookup_ipv4(&self, host: String) -> BoxFuture<Result<BoxIter<Ipv4Addr>, DnsError>> {
        self.lookup(self.family != IpFamily::Ipv6, |inner| async move {
            Ok(inner
                .lookup_ipv4(host, DNS_TIMEOUT)
                .await?
                .filter_map(|ip| match ip {
                    IpAddr::V4(ip) => Some(ip),
                    IpAddr::V6(_) => None,
                })
                .collect())
        })
    }

    fn lookup_ipv6(&self, host: String) -> BoxFuture<Result<BoxIter<Ipv6Addr>, DnsError>> {
        self.lookup(self.family != IpFamily::Ipv4, |inner| async move {
            Ok(inner
                .lookup_ipv6(host, DNS_TIMEOUT)
                .await?
                .filter_map(|ip| match ip {
                    IpAddr::V6(ip) => Some(ip),
                    IpAddr::V4(_) => None,
                })
                .collect())
        })
    }

    fn lookup_txt(&self, host: String) -> BoxFuture<Result<BoxIter<TxtRecordData>, DnsError>> {
        self.lookup(true, |inner| async move {
            Ok(inner.lookup_txt(host, DNS_TIMEOUT).await?.collect())
        })
    }

    fn clear_cache(&self) {
        self.inner.clear_cache();
    }

    fn reset(&self) -> Box<dyn Resolver> {
        self.inner.reset();
        Box::new(OneFamily {
            inner: self.inner.clone(),
            family: self.family,
        })
    }
}
