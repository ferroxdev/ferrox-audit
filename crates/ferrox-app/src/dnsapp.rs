//! The built-in DNS resolver: the configured name servers in rule order, the
//! static hosts, the per-server cache, and the `FakeDNS` pools.
//!
//! The reference's `app/dns` resolves names itself. This module carries the
//! same shape: a name is matched against each server's domain rules, the first
//! server that answers wins, the remaining servers are the fallback, and a
//! server's cache is its own. The transports are `dnsnet`'s.

use crate::json::Json;
use crate::router::{Assets, DomainMatcher, IpMatcher, add_domain, asset_dirs, ip_matcher};
use ferrox_core::dns::{Edns, build_query, parse_answer};
use std::borrow::Cow;
use std::collections::{HashMap, VecDeque};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, ToSocketAddrs};
use std::sync::atomic::{AtomicBool, AtomicU16, Ordering};
use std::sync::{Arc, Condvar, Mutex, OnceLock, Weak, mpsc};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const DEFAULT_TTL: u32 = 300;
const DEFAULT_TIMEOUT: Duration = Duration::from_secs(4);
const HOSTS_TTL: u32 = 10;
const RESOLVE_CACHE_CAP: usize = 4096;
pub(crate) const FAKE_V4_POOL: &str = "198.18.0.0/15";
pub(crate) const FAKE_V6_POOL: &str = "2001:2::/48";
pub(crate) const FAKE_DOUBLE_POOL_SIZE: u32 = 32768;
pub(crate) const FAKE_SINGLE_POOL_SIZE: u32 = 65535;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Strategy {
    Both,
    V4,
    V6,
    System,
}

impl Strategy {
    fn families(self) -> (bool, bool) {
        match self {
            Self::V4 => (true, false),
            Self::V6 => (false, true),
            Self::Both | Self::System => (true, true),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Transport {
    Udp,
    Tcp,
    Tls,
    Doh { cleartext: bool },
    Doq,
    Local,
    Fake,
}

#[derive(Debug)]
struct Endpoint {
    host: String,
    port: u16,
}

#[derive(Debug)]
struct CachePolicy {
    disable: bool,
    serve_stale: bool,
    serve_expired: Duration,
}

#[allow(clippy::struct_excessive_bools)]
struct Server {
    transport: Transport,
    endpoint: Option<Endpoint>,
    path: String,
    matcher: Option<DomainMatcher>,
    implicit_local: bool,
    local_dial: bool,
    skip_fallback: bool,
    final_query: bool,
    policy_id: u32,
    tag: Option<String>,
    id: String,
    timeout: Duration,
    cache: CachePolicy,
    client_ip: Option<IpAddr>,
    expected: Option<IpMatcher>,
    unexpected: Option<IpMatcher>,
    act_prior: bool,
    act_unprior: bool,
    v4: bool,
    v6: bool,
    req_id: AtomicU16,
}

impl Server {
    fn matches(&self, name: &str, lower: &str) -> bool {
        if self.implicit_local && local_name(lower) {
            return true;
        }
        self.matcher
            .as_ref()
            .is_some_and(|matcher| matcher.matches(name, lower))
    }
}

#[allow(clippy::case_sensitive_file_extension_comparisons)]
fn local_name(name: &str) -> bool {
    !name.contains('.')
        || name == "localhost"
        || name.ends_with(".local")
        || name.ends_with(".localdomain")
        || name.ends_with(".lan")
        || name.ends_with(".home.arpa")
        || name.ends_with(".example")
        || name.ends_with(".invalid")
        || name.ends_with(".test")
}

#[derive(Debug)]
struct CacheRecord {
    ips: Vec<IpAddr>,
    rcode: u16,
    expires: Instant,
}

impl CacheRecord {
    fn answer(&self) -> Lookup {
        if self.rcode != 0 {
            return Lookup::Rcode(self.rcode);
        }
        if self.ips.is_empty() {
            return Lookup::Empty;
        }
        let ttl = self
            .expires
            .saturating_duration_since(Instant::now())
            .as_secs()
            .max(1) as u32;
        Lookup::Records(self.ips.clone(), ttl)
    }
}

#[derive(Default)]
struct CacheEntry {
    a: Option<CacheRecord>,
    aaaa: Option<CacheRecord>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum Family {
    A,
    Aaaa,
}

impl Family {
    fn qtype(self) -> u16 {
        match self {
            Self::A => 1,
            Self::Aaaa => 28,
        }
    }

    fn width(self) -> usize {
        match self {
            Self::A => 4,
            Self::Aaaa => 16,
        }
    }

    fn cached(self, entry: &CacheEntry) -> Option<&CacheRecord> {
        match self {
            Self::A => entry.a.as_ref(),
            Self::Aaaa => entry.aaaa.as_ref(),
        }
    }

    fn store(self, entry: &mut CacheEntry, record: CacheRecord) {
        match self {
            Self::A => entry.a = Some(record),
            Self::Aaaa => entry.aaaa = Some(record),
        }
    }
}

#[derive(Debug)]
enum HostTarget {
    Ips(Vec<IpAddr>),
    Domain(String),
    Rcode(u16),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Lookup {
    Records(Vec<IpAddr>, u32),
    Empty,
    Rcode(u16),
    Failed,
    Skipped,
}

impl Lookup {
    fn records(self) -> Option<(Vec<IpAddr>, u32)> {
        match self {
            Self::Records(ips, ttl) => Some((ips, ttl)),
            Self::Empty | Self::Rcode(_) | Self::Failed | Self::Skipped => None,
        }
    }
}

fn run_bounded<T>(deadline: Option<Instant>, run: impl FnOnce() -> T) -> T {
    match deadline {
        Some(deadline) => with_system_deadline(deadline, run),
        None => run(),
    }
}

/// One server query, run by the pool instead of by a thread of the lookup's own.
#[allow(clippy::struct_excessive_bools)]
struct Job {
    slot: usize,
    index: usize,
    name: String,
    v4: bool,
    v6: bool,
    fake_enabled: bool,
    force_local: bool,
    dns_held: bool,
    deadline: Option<Instant>,
    answers: mpsc::Sender<(usize, Lookup)>,
}

/// One worker per configured server: a lookup can start every server it has, and a storm of unique
/// names queues behind the pool instead of starting `servers.len()` threads and sockets per lookup.
/// The queued lookups one pool holds before fresh work fails fast instead of growing memory.
const QUEUE_MAX: usize = 4096;

struct Pool {
    queue: Mutex<VecDeque<Job>>,
    ready: Condvar,
    closed: AtomicBool,
    #[cfg(test)]
    workers: usize,
    #[cfg(test)]
    running: Running,
}

/// How many queries run at once, and the most that ever did: the parallel path's in-flight gate.
#[cfg(test)]
#[derive(Default)]
struct Running {
    now: std::sync::atomic::AtomicUsize,
    peak: std::sync::atomic::AtomicUsize,
}

#[cfg(test)]
impl Running {
    fn enter(&self) -> RunningGuard<'_> {
        let now = self.now.fetch_add(1, Ordering::SeqCst) + 1;
        self.peak.fetch_max(now, Ordering::SeqCst);
        RunningGuard(self)
    }
}

#[cfg(test)]
struct RunningGuard<'a>(&'a Running);

#[cfg(test)]
impl Drop for RunningGuard<'_> {
    fn drop(&mut self) {
        self.0.now.fetch_sub(1, Ordering::SeqCst);
    }
}

impl Pool {
    fn spawn(resolver: &Weak<Resolver>, workers: usize) -> Arc<Self> {
        let pool = Arc::new(Self {
            queue: Mutex::new(VecDeque::new()),
            ready: Condvar::new(),
            closed: AtomicBool::new(false),
            #[cfg(test)]
            workers,
            #[cfg(test)]
            running: Running::default(),
        });
        for _ in 0..workers {
            let pool = Arc::clone(&pool);
            let resolver = resolver.clone();
            thread::spawn(move || pool.work(&resolver));
        }
        pool
    }

    fn push(&self, job: Job) {
        let mut queue = self
            .queue
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if queue.len() >= QUEUE_MAX {
            drop(queue);
            let _ = job.answers.send((job.slot, Lookup::Failed));
            return;
        }
        queue.push_back(job);
        drop(queue);
        self.ready.notify_one();
    }

    fn close(&self) {
        {
            let _queue = self
                .queue
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            self.closed.store(true, Ordering::SeqCst);
        }
        self.ready.notify_all();
    }

    fn work(&self, resolver: &Weak<Resolver>) {
        loop {
            let job = {
                let mut queue = self
                    .queue
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                loop {
                    if self.closed.load(Ordering::SeqCst) {
                        return;
                    }
                    if let Some(job) = queue.pop_front() {
                        break job;
                    }
                    queue = self
                        .ready
                        .wait(queue)
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                }
            };
            let Some(resolver) = resolver.upgrade() else {
                return;
            };
            #[cfg(test)]
            let _running = self.running.enter();
            let server = &resolver.servers[job.index];
            let direct =
                job.force_local || server.local_dial || server.transport == Transport::Local;
            // Resolve a routed UDP hostname before the asset read guard, so a slow system resolver cannot hold a refresh out.
            let target: Result<Option<SocketAddr>, ()> = if !direct
                && server.transport == Transport::Udp
                && !resolver.cached(job.index, &job.name, job.v4, job.v6)
            {
                match server.endpoint.as_ref() {
                    Some(endpoint) => {
                        let budget = job
                            .deadline
                            .map_or_else(
                                || server.timeout,
                                |deadline| deadline.saturating_duration_since(Instant::now()),
                            )
                            .max(Duration::from_millis(1));
                        crate::proxy::dns_socket_bounded(&endpoint.host, endpoint.port, budget)
                            .map_or(Err(()), |target| Ok(Some(target)))
                    }
                    None => Err(()),
                }
            } else {
                Ok(None)
            };
            let _assets = (!job.dns_held && !direct).then(crate::router_script::dns_read_assets);
            let run = || {
                crate::router_script::with_assets_held(true, || {
                    resolver.query_server(
                        job.index,
                        &job.name,
                        job.v4,
                        job.v6,
                        job.fake_enabled,
                        job.force_local,
                        target,
                    )
                })
            };
            let _on_pool = OnPool::enter();
            let bounded = || run_bounded(job.deadline, run);
            let result = if job.dns_held {
                crate::router_script::with_dns_held(bounded)
            } else {
                bounded()
            };
            let _ = job.answers.send((job.slot, result));
        }
    }
}

impl Drop for Resolver {
    fn drop(&mut self) {
        if let Some(pool) = self.pool.get() {
            pool.close();
        }
    }
}

struct HostRule {
    matcher: DomainMatcher,
    target: HostTarget,
}

#[allow(clippy::struct_excessive_bools)]
pub(crate) struct Resolver {
    servers: Vec<Server>,
    hosts: Vec<HostRule>,
    needs_lower: bool,
    strategy: Strategy,
    disable_fallback: bool,
    disable_fallback_if_match: bool,
    parallel: bool,
    cache: Vec<Mutex<HashMap<String, CacheEntry>>>,
    fake: Option<FakePools>,
    pool: OnceLock<Arc<Pool>>,
}

impl Resolver {
    /// The built resolver a root config names, or `None` when the config has
    /// no `dns` block. A block with no servers is the reference's localhost
    /// resolver, not an empty one.
    #[allow(clippy::too_many_lines)]
    pub(crate) fn from_root(root: &Json) -> Result<Option<Self>, String> {
        let Some(dns) = root.get("dns").filter(|dns| !matches!(dns, Json::Null)) else {
            return Ok(None);
        };
        if !matches!(dns, Json::Obj(_)) {
            return Err("dns is not an object".into());
        }
        let strategy = parse_strategy(dns.get("queryStrategy").and_then(Json::as_str));
        let client_ip = parse_ip(dns.get("clientIp").and_then(Json::as_str))?;
        let disable_cache = flag(dns, "disableCache");
        let serve_stale = flag(dns, "serveStale");
        let serve_expired = Duration::from_secs(
            dns.get("serveExpiredTTL")
                .and_then(Json::as_u32)
                .unwrap_or(0) as u64,
        );
        let disable_fallback = flag(dns, "disableFallback");
        let disable_fallback_if_match = flag(dns, "disableFallbackIfMatch");
        let parallel = flag(dns, "enableParallelQuery");
        let tag = dns
            .get("tag")
            .and_then(Json::as_str)
            .filter(|tag| !tag.is_empty())
            .map(str::to_owned);
        warn_unsupported(dns);
        let mut assets = Assets::new(asset_dirs());
        let mut policies = PolicyIds::default();
        let mut servers = Vec::new();
        if let Some(list) = dns.get("servers").and_then(Json::as_arr) {
            for item in list {
                policies.reserve(item);
            }
            for item in list {
                servers.push(parse_server(
                    item,
                    strategy,
                    client_ip,
                    disable_cache,
                    serve_stale,
                    serve_expired,
                    tag.as_deref(),
                    &mut assets,
                    &mut policies,
                )?);
            }
        }
        if servers.is_empty() {
            servers.push(Server {
                transport: Transport::Local,
                endpoint: None,
                path: String::new(),
                matcher: None,
                implicit_local: true,
                local_dial: true,
                skip_fallback: false,
                final_query: false,
                policy_id: 0,
                tag: tag.clone(),
                id: "localhost".to_owned(),
                timeout: DEFAULT_TIMEOUT,
                cache: CachePolicy {
                    disable: disable_cache,
                    serve_stale,
                    serve_expired,
                },
                client_ip,
                expected: None,
                unexpected: None,
                act_prior: false,
                act_unprior: false,
                v4: true,
                v6: true,
                req_id: AtomicU16::new(0),
            });
        }
        let mut hosts = parse_hosts(dns.get("hosts"))?;
        if dns
            .get("useSystemHosts")
            .and_then(Json::as_bool)
            .unwrap_or(false)
        {
            hosts.extend(system_hosts()?);
        }
        let fake_needed = servers
            .iter()
            .any(|server| server.transport == Transport::Fake);
        let fake = parse_fake(root.get("fakeDns"), fake_needed, strategy)?;
        if fake.is_none() && fake_needed {
            return Err("fakedns nameserver without a fakeDns pool".into());
        }
        let cache = (0..servers.len())
            .map(|_| Mutex::new(HashMap::new()))
            .collect();
        let needs_lower = !hosts.is_empty()
            || servers
                .iter()
                .any(|server| server.implicit_local || server.matcher.is_some());
        Ok(Some(Self {
            servers,
            hosts,
            needs_lower,
            strategy,
            disable_fallback,
            disable_fallback_if_match,
            parallel,
            cache,
            fake,
            pool: OnceLock::new(),
        }))
    }

    /// The resolver a hijacking TUN inbound names, for a root config with no
    /// `dns` block. Its queries ride the local dial: the app's own outbound
    /// edges must resolve before the outbound that would carry a routed query
    /// is open, or a captured stub resolver deadlocks against the proxy.
    fn from_tun(root: &Json) -> Result<Option<Self>, String> {
        let Some(inbounds) = root.get("inbounds").and_then(Json::as_arr) else {
            return Ok(None);
        };
        for inbound in inbounds {
            if inbound.get("protocol").and_then(Json::as_str) != Some("tun") {
                continue;
            }
            let field = |key: &str| {
                inbound
                    .get("settings")
                    .and_then(|settings| settings.get(key))
                    .or_else(|| inbound.get(key))
            };
            if field("dns_mode").and_then(Json::as_str) != Some("hijack") {
                continue;
            }
            let address = match field("dns_address") {
                Some(Json::Str(address)) => Some(address.as_str()),
                Some(Json::Arr(items)) => items.iter().find_map(Json::as_str),
                _ => None,
            };
            let Some(address) = address else {
                continue;
            };
            let (Some(ip), _) = crate::tun::parse_address(Some(address), None)? else {
                continue;
            };
            return Ok(Some(Self {
                servers: vec![Server {
                    transport: Transport::Udp,
                    endpoint: Some(Endpoint {
                        host: ip.to_string(),
                        port: 53,
                    }),
                    path: String::new(),
                    matcher: None,
                    implicit_local: false,
                    local_dial: true,
                    skip_fallback: true,
                    final_query: false,
                    policy_id: 0,
                    tag: None,
                    id: "tun-hijack".to_owned(),
                    timeout: DEFAULT_TIMEOUT,
                    cache: CachePolicy {
                        disable: false,
                        serve_stale: false,
                        serve_expired: Duration::ZERO,
                    },
                    client_ip: None,
                    expected: None,
                    unexpected: None,
                    act_prior: false,
                    act_unprior: false,
                    v4: true,
                    v6: true,
                    req_id: AtomicU16::new(0),
                }],
                hosts: Vec::new(),
                needs_lower: false,
                strategy: Strategy::Both,
                disable_fallback: false,
                disable_fallback_if_match: false,
                parallel: false,
                cache: vec![Mutex::new(HashMap::new())],
                fake: None,
                pool: OnceLock::new(),
            }));
        }
        Ok(None)
    }

    pub(crate) fn lookup(self: &Arc<Self>, name: &str) -> Option<(Vec<IpAddr>, u32)> {
        self.lookup_inner(name, false, false).records()
    }

    /// Whether this resolver is the TUN's hijack address, which is reachable only while its
    /// capture is live; a config's own resolver stays usable before the routes land.
    pub(crate) fn is_tun_hijack(&self) -> bool {
        self.servers.len() == 1 && self.servers[0].id == "tun-hijack"
    }

    /// The relay's own outbound addresses resolve through the local dial: a routed DNS query
    /// for the proxy's own name would ask the proxy it is trying to open.
    pub(crate) fn lookup_local(self: &Arc<Self>, name: &str) -> Option<(Vec<IpAddr>, u32)> {
        self.lookup_inner(name, false, true).records()
    }

    /// The same lookup with the answer's kind kept: the DNS lane answers an empty
    /// response and an rcode as themselves instead of calling both a hard error.
    pub(crate) fn lookup_result(self: &Arc<Self>, name: &str) -> Lookup {
        self.lookup_inner(name, false, false)
    }

    pub(crate) fn families(&self) -> (bool, bool) {
        self.strategy.families()
    }

    #[cfg(test)]
    pub(crate) fn lookup_families(
        self: &Arc<Self>,
        name: &str,
        v4: bool,
        v6: bool,
        fake: bool,
    ) -> Option<(Vec<IpAddr>, u32)> {
        self.lookup_with(name, v4, v6, fake, false).records()
    }

    /// The configured resolver's annotated answer, so a script sees an authoritative negative rather than an OS fallback.
    pub(crate) fn lookup_outcome(
        self: &Arc<Self>,
        name: &str,
        v4: bool,
        v6: bool,
        fake: bool,
    ) -> Lookup {
        self.lookup_with(name, v4, v6, fake, false)
    }

    pub(crate) fn script_servers(&self) -> Vec<(String, usize)> {
        self.servers
            .iter()
            .enumerate()
            .map(|(at, server)| (server.id.clone(), at))
            .collect()
    }

    pub(crate) fn script_query(
        &self,
        index: usize,
        name: &str,
        v4: bool,
        v6: bool,
        fake: bool,
    ) -> Lookup {
        self.query_server(index, name, v4, v6, fake, false, Ok(None))
    }

    pub(crate) fn script_lookup(
        self: &Arc<Self>,
        name: &str,
        v4: bool,
        v6: bool,
        fake: bool,
    ) -> Lookup {
        self.lookup_with(name, v4, v6, fake, false)
    }

    #[cfg(test)]
    fn pool_workers(&self) -> usize {
        self.pool.get().map_or(0, |pool| pool.workers)
    }

    #[cfg(test)]
    fn peak_queries(&self) -> usize {
        self.pool
            .get()
            .map_or(0, |pool| pool.running.peak.load(Ordering::SeqCst))
    }

    #[allow(dead_code)]
    pub(crate) fn domain_of(&self, ip: IpAddr) -> Option<String> {
        self.fake.as_ref().and_then(|fake| fake.domain_of(ip))
    }

    fn lookup_inner(self: &Arc<Self>, name: &str, fake_enabled: bool, force_local: bool) -> Lookup {
        let (v4, v6) = self.strategy.families();
        self.lookup_with(name, v4, v6, fake_enabled, force_local)
    }

    #[allow(clippy::fn_params_excessive_bools)]
    fn lookup_with(
        self: &Arc<Self>,
        name: &str,
        v4: bool,
        v6: bool,
        fake_enabled: bool,
        force_local: bool,
    ) -> Lookup {
        if !v4 && !v6 {
            return Lookup::Empty;
        }
        let mut name = Cow::Borrowed(name.trim_end_matches('.'));
        if name.is_empty() {
            return Lookup::Failed;
        }
        let mut lower = if self.hosts.is_empty() {
            String::new()
        } else {
            name.to_ascii_lowercase()
        };
        let mut followed = 0u8;
        loop {
            match self.host_lookup(&name, &lower, v4, v6) {
                Some(HostAnswer::Ips(ips)) if ips.is_empty() => return Lookup::Empty,
                Some(HostAnswer::Ips(ips)) => return Lookup::Records(ips, HOSTS_TTL),
                Some(HostAnswer::Rcode(0)) => return Lookup::Empty,
                Some(HostAnswer::Rcode(code)) => return Lookup::Rcode(code),
                Some(HostAnswer::Alias(next)) if followed < 5 && !next.is_empty() => {
                    name = Cow::Owned(next);
                    followed += 1;
                    lower = if self.hosts.is_empty() {
                        String::new()
                    } else {
                        name.to_ascii_lowercase()
                    };
                }
                Some(HostAnswer::Alias(_)) | None => break,
            }
        }
        if self.strategy == Strategy::System && !fake_enabled {
            return system_lookup(&name, v4, v6);
        }
        if lower.is_empty() && self.needs_lower {
            lower = name.to_ascii_lowercase();
        }
        let mut flags = [false; 32];
        let mut spill = Vec::new();
        let used: &mut [bool] = if self.servers.len() <= flags.len() {
            &mut flags[..self.servers.len()]
        } else {
            spill.resize(self.servers.len(), false);
            spill.as_mut_slice()
        };
        let mut order = Vec::new();
        let mut matched = false;
        for (index, server) in self.servers.iter().enumerate() {
            if server.matches(&name, &lower) {
                used[index] = true;
                matched = true;
                order.push(index);
                if server.final_query {
                    return self.ask(&order, &name, v4, v6, fake_enabled, force_local);
                }
            }
        }
        if !(self.disable_fallback || (self.disable_fallback_if_match && matched)) {
            for (index, server) in self.servers.iter().enumerate() {
                if used[index] || server.skip_fallback {
                    continue;
                }
                used[index] = true;
                order.push(index);
                if server.final_query {
                    break;
                }
            }
        }
        if order.is_empty() {
            return Lookup::Failed;
        }
        self.ask(&order, &name, v4, v6, fake_enabled, force_local)
    }

    #[allow(clippy::fn_params_excessive_bools)]
    fn ask(
        self: &Arc<Self>,
        order: &[usize],
        name: &str,
        v4: bool,
        v6: bool,
        fake_enabled: bool,
        force_local: bool,
    ) -> Lookup {
        if self.parallel && !crate::router_script::dns_held() && !on_pool() {
            self.ask_parallel(order, name, v4, v6, fake_enabled, force_local)
        } else {
            self.ask_serial(order, name, v4, v6, fake_enabled, force_local)
        }
    }

    #[allow(clippy::fn_params_excessive_bools)]
    fn ask_serial(
        &self,
        order: &[usize],
        name: &str,
        v4: bool,
        v6: bool,
        fake_enabled: bool,
        force_local: bool,
    ) -> Lookup {
        let mut last_rcode = None;
        let mut empty = false;
        let mut skipped = false;
        for &index in order {
            if system_deadline().is_some_and(|deadline| Instant::now() >= deadline) {
                break;
            }
            match self.query_server(index, name, v4, v6, fake_enabled, force_local, Ok(None)) {
                Lookup::Records(ips, ttl) if !ips.is_empty() => return Lookup::Records(ips, ttl),
                Lookup::Records(_, _) | Lookup::Empty => empty = true,
                Lookup::Rcode(code) => last_rcode = Some(code),
                Lookup::Failed => {}
                Lookup::Skipped => skipped = true,
            }
        }
        last_rcode.map(Lookup::Rcode).unwrap_or(if empty {
            Lookup::Empty
        } else if skipped {
            Lookup::Skipped
        } else {
            Lookup::Failed
        })
    }

    /// Every group starts together; one group's answer wins and the next group is consulted
    /// only when every server before it failed. The reference groups adjacent servers by `policyID`.
    #[allow(clippy::fn_params_excessive_bools)]
    fn ask_parallel(
        self: &Arc<Self>,
        order: &[usize],
        name: &str,
        v4: bool,
        v6: bool,
        fake_enabled: bool,
        force_local: bool,
    ) -> Lookup {
        let pool = self
            .pool
            .get_or_init(|| Pool::spawn(&Arc::downgrade(self), self.servers.len().max(1)));
        let (sender, receiver) = mpsc::channel();
        // A nested lookup inherits its ancestor's guard, so it must drain before that ancestor can release it.
        let nested = crate::router_script::dns_held();
        let mut results: Vec<Option<Lookup>> = (0..order.len()).map(|_| None).collect();
        let mut last_rcode = None;
        let mut empty = false;
        let mut skipped = false;
        let mut start = 0;
        while start < order.len() {
            if system_deadline().is_some_and(|deadline| Instant::now() >= deadline) {
                break;
            }
            let mut end = start + 1;
            while end < order.len()
                && self.servers[order[end]].policy_id == self.servers[order[start]].policy_id
            {
                end += 1;
            }
            // Only this policy's group is queued, so a later group's servers never see its answer.
            for (slot, &index) in order.iter().enumerate().take(end).skip(start) {
                pool.push(Job {
                    slot,
                    index,
                    name: name.to_owned(),
                    v4,
                    v6,
                    fake_enabled,
                    force_local,
                    dns_held: nested,
                    deadline: system_deadline(),
                    answers: sender.clone(),
                });
            }
            loop {
                if let Some(slot) = (start..end).find(|&slot| {
                    matches!(
                        results[slot].as_ref(),
                        Some(Lookup::Records(ips, _)) if !ips.is_empty()
                    )
                }) {
                    if nested {
                        while results[start..end].iter().any(Option::is_none) {
                            let answer = match system_deadline() {
                                Some(deadline) => receiver.recv_timeout(
                                    deadline
                                        .saturating_duration_since(Instant::now())
                                        .max(Duration::from_millis(1)),
                                ),
                                None => receiver
                                    .recv()
                                    .map_err(|_| mpsc::RecvTimeoutError::Disconnected),
                            };
                            let Ok((late, result)) = answer else {
                                break;
                            };
                            results[late] = Some(result);
                        }
                    }
                    if let Some(Lookup::Records(ips, ttl)) = results[slot].take() {
                        return Lookup::Records(ips, ttl);
                    }
                }
                if results[start..end].iter().all(Option::is_some) {
                    break;
                }
                let answer = match system_deadline() {
                    Some(deadline) => receiver.recv_timeout(
                        deadline
                            .saturating_duration_since(Instant::now())
                            .max(Duration::from_millis(1)),
                    ),
                    None => receiver
                        .recv()
                        .map_err(|_| mpsc::RecvTimeoutError::Disconnected),
                };
                let Ok((slot, result)) = answer else {
                    break;
                };
                results[slot] = Some(result);
            }
            for result in results[start..end].iter().flatten() {
                match result {
                    Lookup::Records(_, _) | Lookup::Empty => empty = true,
                    Lookup::Rcode(code) => last_rcode = Some(*code),
                    Lookup::Failed => {}
                    Lookup::Skipped => skipped = true,
                }
            }
            start = end;
        }
        last_rcode.map(Lookup::Rcode).unwrap_or(if empty {
            Lookup::Empty
        } else if skipped {
            Lookup::Skipped
        } else {
            Lookup::Failed
        })
    }

    fn cached(&self, index: usize, name: &str, v4: bool, v6: bool) -> bool {
        let server = &self.servers[index];
        if server.cache.disable {
            return false;
        }
        let Ok(held) = self.cache[index].lock() else {
            return false;
        };
        let Some(entry) = held.get(name) else {
            return false;
        };
        let now = Instant::now();
        let live = |family: Family| {
            family
                .cached(entry)
                .is_some_and(|record| record.expires > now)
        };
        (!v4 || !server.v4 || live(Family::A)) && (!v6 || !server.v6 || live(Family::Aaaa))
    }

    #[allow(clippy::fn_params_excessive_bools)]
    #[allow(clippy::too_many_arguments)]
    fn query_server(
        &self,
        index: usize,
        name: &str,
        v4: bool,
        v6: bool,
        fake_enabled: bool,
        force_local: bool,
        target: Result<Option<SocketAddr>, ()>,
    ) -> Lookup {
        let server = &self.servers[index];
        if server.transport == Transport::Fake && !fake_enabled {
            return Lookup::Skipped;
        }
        let mut ips = Vec::new();
        let mut ttl = u32::MAX;
        let mut families = 0u8;
        let mut rcode = None;
        let mut empty = false;
        let mut failed = false;
        if v4 && server.v4 {
            match self.family(index, name, Family::A, force_local, target) {
                Lookup::Records(mut found, found_ttl) => {
                    ttl = ttl.min(found_ttl);
                    if ips.is_empty() {
                        ips = found;
                    } else {
                        ips.append(&mut found);
                    }
                    families += 1;
                }
                Lookup::Rcode(code) => rcode = Some(code),
                Lookup::Empty => empty = true,
                Lookup::Failed => failed = true,
                Lookup::Skipped => {}
            }
        }
        if v6 && server.v6 {
            match self.family(index, name, Family::Aaaa, force_local, target) {
                Lookup::Records(mut found, found_ttl) => {
                    ttl = ttl.min(found_ttl);
                    if ips.is_empty() {
                        ips = found;
                    } else {
                        ips.append(&mut found);
                    }
                    families += 1;
                }
                Lookup::Rcode(code) => rcode = Some(code),
                Lookup::Empty => empty = true,
                Lookup::Failed => failed = true,
                Lookup::Skipped => {}
            }
        }
        if !ips.is_empty() {
            let ips = self.filter(index, ips);
            if !ips.is_empty() {
                let ttl = if families > 1 {
                    ttl.min(DEFAULT_TTL)
                } else {
                    ttl
                };
                return Lookup::Records(ips, ttl);
            }
        }
        if let Some(code) = rcode {
            return Lookup::Rcode(code);
        }
        if failed {
            Lookup::Failed
        } else if empty {
            Lookup::Empty
        } else {
            Lookup::Failed
        }
    }

    fn filter(&self, index: usize, mut ips: Vec<IpAddr>) -> Vec<IpAddr> {
        let server = &self.servers[index];
        if let Some(expected) = server.expected.as_ref().filter(|_| !server.act_prior) {
            ips.retain(|ip| expected.matches(*ip));
            if ips.is_empty() {
                return ips;
            }
        }
        if let Some(unexpected) = server.unexpected.as_ref().filter(|_| !server.act_unprior) {
            ips.retain(|ip| !unexpected.matches(*ip));
            if ips.is_empty() {
                return ips;
            }
        }
        if let Some(expected) = server.expected.as_ref().filter(|_| server.act_prior) {
            let matched: Vec<IpAddr> = ips
                .iter()
                .copied()
                .filter(|ip| expected.matches(*ip))
                .collect();
            if !matched.is_empty() {
                ips = matched;
            }
        }
        if let Some(unexpected) = server.unexpected.as_ref().filter(|_| server.act_unprior) {
            let unmatched: Vec<IpAddr> = ips
                .iter()
                .copied()
                .filter(|ip| !unexpected.matches(*ip))
                .collect();
            if !unmatched.is_empty() {
                ips = unmatched;
            }
        }
        ips
    }

    fn family(
        &self,
        index: usize,
        name: &str,
        family: Family,
        force_local: bool,
        target: Result<Option<SocketAddr>, ()>,
    ) -> Lookup {
        let server = &self.servers[index];
        if server.transport == Transport::Fake {
            return match self
                .fake
                .as_ref()
                .and_then(|fake| fake.allocate(name, family))
            {
                Some((ips, ttl)) => Lookup::Records(ips, ttl),
                None => Lookup::Failed,
            };
        }
        let mut stale = None;
        if !server.cache.disable {
            let Ok(held) = self.cache[index].lock() else {
                return Lookup::Failed;
            };
            if let Some(entry) = held.get(name)
                && let Some(record) = family.cached(entry)
            {
                if record.expires > Instant::now() {
                    return record.answer();
                }
                if server.cache.serve_stale
                    && (server.cache.serve_expired.is_zero()
                        || record.expires + server.cache.serve_expired > Instant::now())
                {
                    stale = Some(record.answer());
                }
            }
        }
        let fetched = self.fetch(index, name, family, force_local, target);
        let cacheable = match &fetched {
            Lookup::Records(ips, ttl) => Some((ips.clone(), 0, *ttl)),
            Lookup::Rcode(code) => Some((Vec::new(), *code, DEFAULT_TTL)),
            Lookup::Empty => Some((Vec::new(), 0, DEFAULT_TTL)),
            Lookup::Failed | Lookup::Skipped => None,
        };
        if let Some((ips, rcode, ttl)) = cacheable {
            if !server.cache.disable
                && let Ok(mut held) = self.cache[index].lock()
            {
                if held.len() >= RESOLVE_CACHE_CAP {
                    held.clear();
                }
                let entry = held.entry(name.to_owned()).or_default();
                family.store(
                    entry,
                    CacheRecord {
                        ips,
                        rcode,
                        expires: Instant::now() + Duration::from_secs(u64::from(ttl.max(1))),
                    },
                );
            }
            fetched
        } else {
            stale.unwrap_or(Lookup::Failed)
        }
    }

    #[allow(clippy::too_many_lines)]
    fn fetch(
        &self,
        index: usize,
        name: &str,
        family: Family,
        force_local: bool,
        target: Result<Option<SocketAddr>, ()>,
    ) -> Lookup {
        let server = &self.servers[index];
        if server.transport == Transport::Local {
            return match family {
                Family::A => system_lookup(name, true, false),
                Family::Aaaa => system_lookup(name, false, true),
            };
        }
        let Some(endpoint) = server.endpoint.as_ref() else {
            return Lookup::Failed;
        };
        let timeout = system_budget(server.timeout);
        if timeout.is_zero() {
            return Lookup::Failed;
        }
        let qtype = family.qtype();
        let id = match server.transport {
            Transport::Doh { .. } | Transport::Doq => 0,
            _ => server
                .req_id
                .fetch_add(1, Ordering::Relaxed)
                .wrapping_add(1),
        };
        let padding = match server.transport {
            Transport::Doh { .. } => random_padding(),
            _ => 0,
        };
        let edns = Edns {
            client_ip: server.client_ip,
            padding,
        };
        let name = fqdn(name);
        let Some(query) = build_query(id, name.as_bytes(), qtype, Some(edns)) else {
            return Lookup::Failed;
        };
        let response = match &server.transport {
            Transport::Udp => {
                let routed = match target {
                    Ok(Some(target)) => match crate::proxy::dns_udp_target(
                        target,
                        server.tag.as_deref(),
                        &query,
                        timeout,
                    ) {
                        Ok(Some(answer)) => Ok(answer),
                        Ok(None) => crate::dnsnet::udp_target(target, &query, timeout),
                        Err(error) => Err(error),
                    },
                    Ok(None) => crate::dnsnet::udp(
                        &endpoint.host,
                        endpoint.port,
                        &query,
                        server.tag.as_deref(),
                        None,
                        timeout,
                        server.local_dial || force_local,
                    ),
                    Err(()) => Err("dns endpoint lookup failed".to_owned()),
                };
                let Ok(answer) = routed else {
                    return Lookup::Failed;
                };
                if parse_answer(&answer).is_some_and(|answer| answer.truncated) {
                    let timeout = system_budget(server.timeout);
                    if timeout.is_zero() {
                        return Lookup::Failed;
                    }
                    let Ok(answer) = crate::dnsnet::tcp(
                        &endpoint.host,
                        endpoint.port,
                        &query,
                        server.tag.as_deref(),
                        None,
                        timeout,
                        server.local_dial || force_local,
                    ) else {
                        return Lookup::Failed;
                    };
                    answer
                } else {
                    answer
                }
            }
            Transport::Tcp => {
                match crate::dnsnet::tcp(
                    &endpoint.host,
                    endpoint.port,
                    &query,
                    server.tag.as_deref(),
                    None,
                    timeout,
                    server.local_dial || force_local,
                ) {
                    Ok(answer) => answer,
                    Err(_) => return Lookup::Failed,
                }
            }
            Transport::Tls => {
                match crate::dnsnet::tls(
                    &endpoint.host,
                    endpoint.port,
                    &query,
                    server.tag.as_deref(),
                    None,
                    timeout,
                    server.local_dial || force_local,
                ) {
                    Ok(answer) => answer,
                    Err(_) => return Lookup::Failed,
                }
            }
            Transport::Doh { cleartext } => match crate::dnsnet::doh(
                &endpoint.host,
                endpoint.port,
                &server.path,
                *cleartext,
                &query,
                server.tag.as_deref(),
                None,
                timeout,
                server.local_dial || force_local,
            ) {
                Ok(answer) => answer,
                Err(_) => return Lookup::Failed,
            },
            Transport::Doq => {
                match crate::dnsnet::doq(&endpoint.host, endpoint.port, &query, timeout) {
                    Ok(answer) => answer,
                    Err(_) => return Lookup::Failed,
                }
            }
            Transport::Local | Transport::Fake => return Lookup::Failed,
        };
        if !ferrox_core::dns::answer_matches_question(&response, name.as_bytes(), qtype) {
            return Lookup::Failed;
        }
        let Some(answer) = parse_answer(&response) else {
            return Lookup::Failed;
        };
        if id != 0 && answer.id != id {
            return Lookup::Failed;
        }
        if answer.rcode != 0 {
            return Lookup::Rcode(answer.rcode);
        }
        let mut ips = Vec::new();
        let mut ttl = u32::MAX;
        for record in &answer.records {
            if record.kind != qtype || record.class != 1 || record.rdata.len() != family.width() {
                continue;
            }
            let ip = match family {
                Family::A => IpAddr::V4(Ipv4Addr::new(
                    record.rdata[0],
                    record.rdata[1],
                    record.rdata[2],
                    record.rdata[3],
                )),
                Family::Aaaa => {
                    let mut octets = [0u8; 16];
                    octets.copy_from_slice(&record.rdata);
                    IpAddr::V6(Ipv6Addr::from(octets))
                }
            };
            ips.push(ip);
            ttl = ttl.min(record.ttl.max(1));
        }
        if ips.is_empty() {
            Lookup::Empty
        } else {
            Lookup::Records(ips, if ttl == u32::MAX { DEFAULT_TTL } else { ttl })
        }
    }

    fn host_lookup(&self, name: &str, lower: &str, v4: bool, v6: bool) -> Option<HostAnswer> {
        if self.hosts.is_empty() {
            return None;
        }
        let mut ips = Vec::new();
        let mut domain = None;
        let mut found = false;
        for rule in &self.hosts {
            if !rule.matcher.matches(name, lower) {
                continue;
            }
            found = true;
            match &rule.target {
                HostTarget::Ips(held) => ips.extend(held.iter().copied()),
                HostTarget::Domain(to) => domain = Some(to.clone()),
                HostTarget::Rcode(0) => return Some(HostAnswer::Ips(Vec::new())),
                HostTarget::Rcode(code) => return Some(HostAnswer::Rcode(*code)),
            }
        }
        if !found {
            return None;
        }
        if let Some(domain) = domain.filter(|_| ips.is_empty()) {
            return Some(HostAnswer::Alias(domain));
        }
        ips.retain(|ip| (ip.is_ipv4() && v4) || (ip.is_ipv6() && v6));
        ips.sort_unstable();
        ips.dedup();
        Some(HostAnswer::Ips(ips))
    }
}

thread_local! {
    static ON_POOL: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

struct OnPool(bool);

impl OnPool {
    fn enter() -> Self {
        let previous = ON_POOL.with(|flag| flag.replace(true));
        Self(previous)
    }
}

impl Drop for OnPool {
    fn drop(&mut self) {
        ON_POOL.with(|flag| flag.set(self.0));
    }
}

fn on_pool() -> bool {
    ON_POOL.with(std::cell::Cell::get)
}

thread_local! {
    static SYSTEM_DEADLINE: std::cell::Cell<Option<Instant>> = const { std::cell::Cell::new(None) };
}

/// A cold routing-script load runs inside one absolute budget: an OS lookup it starts must answer inside it, not hold the asset read guard.
pub(crate) fn with_system_deadline<T>(deadline: Instant, run: impl FnOnce() -> T) -> T {
    let previous = SYSTEM_DEADLINE.with(|slot| slot.replace(Some(deadline)));
    let _restore = SystemDeadline(previous);
    run()
}

struct SystemDeadline(Option<Instant>);

impl Drop for SystemDeadline {
    fn drop(&mut self) {
        SYSTEM_DEADLINE.with(|slot| slot.set(self.0));
    }
}

/// The absolute cold-load deadline when one is set.
pub(crate) fn system_deadline() -> Option<Instant> {
    SYSTEM_DEADLINE.with(std::cell::Cell::get)
}

/// The remaining cold-load budget when one is set, else `default`.
pub(crate) fn system_budget(default: Duration) -> Duration {
    SYSTEM_DEADLINE
        .with(std::cell::Cell::get)
        .map_or(default, |deadline| {
            deadline.saturating_duration_since(Instant::now())
        })
}

#[derive(Debug)]
enum HostAnswer {
    Ips(Vec<IpAddr>),
    Alias(String),
    Rcode(u16),
}

fn system_lookup(name: &str, v4: bool, v6: bool) -> Lookup {
    let bounded = SYSTEM_DEADLINE.with(std::cell::Cell::get);
    let addrs: Vec<std::net::SocketAddr> = if let Some(deadline) = bounded {
        let budget = deadline.saturating_duration_since(Instant::now());
        if budget.is_zero() {
            return Lookup::Failed;
        }
        let Some(addrs) = crate::proxy::resolve_bounded(name, 0, budget, |name, _| {
            use std::net::ToSocketAddrs;
            (name, 0u16)
                .to_socket_addrs()
                .map(std::iter::Iterator::collect)
        }) else {
            return Lookup::Failed;
        };
        addrs
    } else {
        let Ok(addrs) = (name, 0u16).to_socket_addrs() else {
            return Lookup::Failed;
        };
        addrs.collect()
    };
    let mut ips: Vec<IpAddr> = addrs
        .into_iter()
        .map(|addr| addr.ip())
        .filter(|ip| (ip.is_ipv4() && v4) || (ip.is_ipv6() && v6))
        .collect();
    ips.sort_unstable();
    ips.dedup();
    if ips.is_empty() {
        Lookup::Empty
    } else {
        Lookup::Records(ips, DEFAULT_TTL)
    }
}

fn fqdn(name: &str) -> String {
    if name.ends_with('.') {
        name.to_owned()
    } else {
        format!("{name}.")
    }
}

fn parse_strategy(text: Option<&str>) -> Strategy {
    match text.map(str::to_ascii_lowercase).as_deref() {
        Some(
            "useip4" | "useipv4" | "use_ip4" | "use_ipv4" | "use_ip_v4" | "use-ip4" | "use-ipv4"
            | "use-ip-v4",
        ) => Strategy::V4,
        Some(
            "useip6" | "useipv6" | "use_ip6" | "use_ipv6" | "use_ip_v6" | "use-ip6" | "use-ipv6"
            | "use-ip-v6",
        ) => Strategy::V6,
        Some("usesys" | "usesystem" | "use_sys" | "use_system" | "use-sys" | "use-system") => {
            Strategy::System
        }
        _ => Strategy::Both,
    }
}

fn flag(dns: &Json, key: &str) -> bool {
    dns.get(key).and_then(Json::as_bool).unwrap_or(false)
}

fn warn_unsupported(dns: &Json) {
    if dns
        .get("script")
        .and_then(Json::as_str)
        .is_some_and(|script| !script.is_empty())
    {
        eprintln!("dns: the script is not carried; querying the configured servers");
    }
}

fn empty_filter(value: &Json) -> bool {
    match value {
        Json::Null => true,
        Json::Str(text) => text.trim().is_empty(),
        Json::Arr(items) => items.is_empty(),
        _ => false,
    }
}

fn parse_ip_filter(
    value: Option<&Json>,
    assets: &mut Assets,
    field: &str,
) -> Result<(Option<IpMatcher>, bool), String> {
    let Some(value) = value.filter(|value| !empty_filter(value)) else {
        return Ok((None, false));
    };
    let items: Vec<String> = match value {
        Json::Str(text) => text.split(',').map(|item| item.trim().to_owned()).collect(),
        Json::Arr(items) => items
            .iter()
            .map(|item| {
                item.as_str()
                    .map(str::trim)
                    .map(str::to_owned)
                    .ok_or_else(|| format!("{field} is not a string"))
            })
            .collect::<Result<Vec<_>, _>>()?,
        _ => return Err(format!("{field} is not a string or array")),
    };
    let mut rules = Vec::new();
    let mut prior = false;
    for item in items {
        if item == "*" {
            prior = true;
        } else if !item.is_empty() {
            rules.push(Json::Str(item));
        }
    }
    if rules.is_empty() {
        return Ok((None, prior));
    }
    let matcher = ip_matcher(&Json::Arr(rules), assets, field)?;
    Ok((Some(matcher), prior))
}

fn parse_ip(text: Option<&str>) -> Result<Option<IpAddr>, String> {
    match text {
        None => Ok(None),
        Some(text) => text
            .parse()
            .map(Some)
            .map_err(|_| format!("dns: `{text}` is not an IP address")),
    }
}

#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
fn parse_server(
    item: &Json,
    strategy: Strategy,
    client_ip: Option<IpAddr>,
    disable_cache: bool,
    serve_stale: bool,
    serve_expired: Duration,
    default_tag: Option<&str>,
    assets: &mut Assets,
    policies: &mut PolicyIds,
) -> Result<Server, String> {
    let (
        address,
        port,
        domains,
        skip_fallback,
        final_query,
        policy_id,
        own_strategy,
        own_client,
        timeout,
        own_cache,
        own_stale,
        own_expired,
    ) = match item {
        Json::Str(address) => (
            address.as_str(),
            None,
            None,
            false,
            false,
            policies.get(item),
            strategy,
            client_ip,
            DEFAULT_TIMEOUT,
            disable_cache,
            serve_stale,
            serve_expired,
        ),
        Json::Obj(_) => {
            let address = item
                .get("address")
                .and_then(Json::as_str)
                .ok_or_else(|| "dns: nameserver has no address".to_owned())?;
            (
                address,
                item.get("port").and_then(Json::as_port),
                item.get("domains"),
                item.get("skipFallback")
                    .and_then(Json::as_bool)
                    .unwrap_or(false),
                item.get("finalQuery")
                    .and_then(Json::as_bool)
                    .unwrap_or(false),
                item.get("policyID")
                    .and_then(Json::as_u32)
                    .unwrap_or_else(|| policies.get(item)),
                parse_strategy(item.get("queryStrategy").and_then(Json::as_str)),
                parse_ip(item.get("clientIp").and_then(Json::as_str))?.or(client_ip),
                Duration::from_millis(
                    item.get("timeoutMs").and_then(Json::as_u32).unwrap_or(4000) as u64
                ),
                item.get("disableCache")
                    .and_then(Json::as_bool)
                    .unwrap_or(disable_cache),
                item.get("serveStale")
                    .and_then(Json::as_bool)
                    .unwrap_or(serve_stale),
                Duration::from_secs(
                    item.get("serveExpiredTTL")
                        .and_then(Json::as_u32)
                        .unwrap_or(serve_expired.as_secs() as u32) as u64,
                ),
            )
        }
        _ => return Err("dns: nameserver is not a string or object".into()),
    };
    let (transport, endpoint, path, implicit_local, local_dial) = parse_address(address, port)?;
    let tag = item
        .get("tag")
        .and_then(Json::as_str)
        .filter(|tag| !tag.is_empty())
        .or(default_tag)
        .map(str::to_owned);
    let mut matcher = DomainMatcher::new();
    let any_domain = parse_domains(domains, &mut matcher, assets)?;
    let (own_v4, own_v6) = own_strategy.families();
    let (global_v4, global_v6) = strategy.families();
    let expected_value = item
        .get("expectedIPs")
        .filter(|value| !empty_filter(value))
        .or_else(|| item.get("expectIPs"));
    let unexpected_value = item.get("unexpectedIPs");
    let (expected, act_prior) = parse_ip_filter(expected_value, assets, "dns expectedIPs")?;
    let (unexpected, act_unprior) = parse_ip_filter(unexpected_value, assets, "dns unexpectedIPs")?;
    Ok(Server {
        transport,
        endpoint,
        path,
        matcher: any_domain.then_some(matcher),
        implicit_local,
        local_dial,
        skip_fallback,
        final_query,
        policy_id,
        tag,
        id: item
            .get("id")
            .and_then(Json::as_str)
            .unwrap_or_default()
            .to_owned(),
        timeout,
        cache: CachePolicy {
            disable: own_cache,
            serve_stale: own_stale,
            serve_expired: own_expired,
        },
        client_ip: own_client,
        expected,
        unexpected,
        act_prior,
        act_unprior,
        v4: own_v4 && global_v4,
        v6: own_v6 && global_v6,
        req_id: AtomicU16::new(0),
    })
}

#[derive(Default)]
struct PolicyIds {
    ids: HashMap<String, u32>,
    reserved: Vec<u32>,
    next: u32,
}

impl PolicyIds {
    /// An explicit `policyID` must not be handed to a server that names none.
    fn reserve(&mut self, item: &Json) {
        let Some(id) = item.get("policyID").and_then(Json::as_u32) else {
            return;
        };
        if !self.reserved.contains(&id) {
            self.reserved.push(id);
        }
    }

    /// The reference groups servers whose policy fields agree, in first-seen order starting at 1.
    fn get(&mut self, item: &Json) -> u32 {
        let mut key = String::new();
        key.push_str("client=");
        key.push_str(
            item.get("clientIp")
                .and_then(Json::as_str)
                .unwrap_or("none")
                .trim(),
        );
        key.push_str(if flag(item, "skipFallback") {
            "|skip=1|"
        } else {
            "|skip=0|"
        });
        key.push_str("qs=");
        key.push_str(
            &item
                .get("queryStrategy")
                .and_then(Json::as_str)
                .unwrap_or("")
                .trim()
                .to_ascii_lowercase(),
        );
        key.push_str("|tag=");
        key.push_str(
            &item
                .get("tag")
                .and_then(Json::as_str)
                .unwrap_or("")
                .trim()
                .to_ascii_lowercase(),
        );
        for (name, value) in [
            ("domains", item.get("domains")),
            ("expected", item.get("expectedIPs")),
            ("expect", item.get("expectIPs")),
            ("unexpected", item.get("unexpectedIPs")),
        ] {
            key.push('|');
            key.push_str(name);
            key.push('=');
            let mut list: Vec<String> = match value {
                Some(Json::Str(text)) => text
                    .split(',')
                    .map(|part| part.trim().to_ascii_lowercase())
                    .collect(),
                Some(Json::Arr(items)) => items
                    .iter()
                    .filter_map(Json::as_str)
                    .map(|part| part.trim().to_ascii_lowercase())
                    .collect(),
                _ => Vec::new(),
            };
            list.sort();
            if list.is_empty() {
                key.push_str("[]");
            } else {
                key.push_str(&list.join(","));
            }
        }
        if let Some(id) = self.ids.get(&key) {
            return *id;
        }
        loop {
            self.next += 1;
            if !self.reserved.contains(&self.next) {
                break;
            }
        }
        self.ids.insert(key, self.next);
        self.next
    }
}

type AddressParts = (Transport, Option<Endpoint>, String, bool, bool);

fn parse_domains(
    domains: Option<&Json>,
    matcher: &mut DomainMatcher,
    assets: &mut Assets,
) -> Result<bool, String> {
    let Some(list) = domains.filter(|list| !matches!(list, Json::Null)) else {
        return Ok(false);
    };
    let items: Vec<&str> = match list {
        Json::Str(text) => text.split(',').collect(),
        Json::Arr(items) => items
            .iter()
            .map(|item| {
                item.as_str()
                    .ok_or_else(|| "dns: domain is not a string".to_owned())
            })
            .collect::<Result<Vec<_>, _>>()?,
        _ => return Err("dns: domains is not a string or array".into()),
    };
    for item in items {
        add_domain(matcher, item.trim(), assets)?;
    }
    matcher.finish()?;
    Ok(true)
}

fn parse_address(address: &str, port: Option<u16>) -> Result<AddressParts, String> {
    let lower = address.to_ascii_lowercase();
    if lower == "localhost" {
        return Ok((Transport::Local, None, String::new(), true, true));
    }
    if lower == "fakedns" {
        return Ok((Transport::Fake, None, String::new(), false, true));
    }
    let (scheme, rest) = match address.split_once("://") {
        Some((scheme, rest)) => (scheme.to_ascii_lowercase(), rest),
        None => {
            return Ok((
                Transport::Udp,
                Some(Endpoint {
                    host: address.to_owned(),
                    port: port.unwrap_or(53),
                }),
                String::new(),
                false,
                false,
            ));
        }
    };
    let (authority, path) = match rest.split_once('/') {
        Some((authority, path)) => (authority, format!("/{path}")),
        None => (rest, String::new()),
    };
    let (host, default_port, transport, path) = match scheme.as_str() {
        "https" | "https+local" => (authority, 443, Transport::Doh { cleartext: false }, path),
        "h2c" | "h2c+local" => (authority, 80, Transport::Doh { cleartext: true }, path),
        "quic" | "quic+local" => (authority, 853, Transport::Doq, String::new()),
        "tls" | "tls+local" => (authority, 853, Transport::Tls, String::new()),
        "tcp" | "tcp+local" => (authority, 53, Transport::Tcp, String::new()),
        "udp" | "udp+local" => (authority, 53, Transport::Udp, String::new()),
        other => {
            return Err(format!(
                "dns: no available name server could be created from `{other}://{rest}`"
            ));
        }
    };
    // The local spellings and DoQ are the reference's direct dials; every other form is routed.
    let local_dial = scheme.ends_with("+local") || matches!(transport, Transport::Doq);
    let (host, embed) = split_host_port(host);
    let port = embed.or(port).unwrap_or(default_port);
    if host.is_empty() {
        return Err(format!("dns: `{address}` names no host"));
    }
    Ok((
        transport,
        Some(Endpoint {
            host: host.to_owned(),
            port,
        }),
        path,
        false,
        local_dial,
    ))
}

fn split_host_port(authority: &str) -> (&str, Option<u16>) {
    if let Some(rest) = authority.strip_prefix('[')
        && let Some((host, tail)) = rest.split_once(']')
    {
        let port = tail.strip_prefix(':').and_then(|port| port.parse().ok());
        return (host, port);
    }
    match authority.rsplit_once(':') {
        Some((host, port)) if !host.contains(':') => match port.parse() {
            Ok(port) => (host, Some(port)),
            Err(_) => (authority, None),
        },
        _ => (authority, None),
    }
}

fn parse_hosts(value: Option<&Json>) -> Result<Vec<HostRule>, String> {
    let Some(Json::Obj(entries)) = value.filter(|value| !matches!(value, Json::Null)) else {
        return Ok(Vec::new());
    };
    let mut assets = Assets::new(asset_dirs());
    let mut rules = Vec::new();
    for (pattern, value) in entries {
        let mut matcher = DomainMatcher::new();
        let pattern = if pattern.contains(':') {
            pattern.clone()
        } else {
            format!("full:{pattern}")
        };
        add_domain(&mut matcher, &pattern, &mut assets)?;
        matcher.finish()?;
        let target = match value {
            Json::Str(text) if text.starts_with('#') => {
                let code = text[1..]
                    .parse::<u16>()
                    .map_err(|_| format!("dns: hosts `{pattern}` has rcode `{text}`"))?;
                HostTarget::Rcode(code)
            }
            Json::Str(text) => match text.parse() {
                Ok(ip) => HostTarget::Ips(vec![ip]),
                Err(_) => HostTarget::Domain(text.clone()),
            },
            Json::Arr(items) => {
                let mut ips = Vec::new();
                let mut domain = None;
                for item in items {
                    let text = item
                        .as_str()
                        .ok_or_else(|| "dns: hosts value is not a string".to_owned())?;
                    match text.parse() {
                        Ok(ip) => ips.push(ip),
                        Err(_) => {
                            domain.get_or_insert_with(|| text.to_owned());
                        }
                    }
                }
                match domain {
                    Some(domain) => HostTarget::Domain(domain),
                    None => HostTarget::Ips(ips),
                }
            }
            _ => return Err("dns: hosts value is not a string or array".into()),
        };
        rules.push(HostRule { matcher, target });
    }
    Ok(rules)
}

fn system_hosts() -> Result<Vec<HostRule>, String> {
    let path = if cfg!(windows) {
        let root = std::env::var("SystemRoot").unwrap_or_else(|_| "C:\\Windows".to_owned());
        format!("{root}\\System32\\drivers\\etc\\hosts")
    } else {
        "/etc/hosts".to_owned()
    };
    let text = std::fs::read_to_string(&path).map_err(|error| format!("dns: {path}: {error}"))?;
    let mut assets = Assets::new(asset_dirs());
    let mut rules = Vec::new();
    for line in text.lines() {
        let line = line.split('#').next().unwrap_or("");
        let mut fields = line.split_whitespace();
        let Some(ip) = fields.next() else { continue };
        let Ok(ip) = ip.parse::<IpAddr>() else {
            continue;
        };
        for name in fields {
            let mut matcher = DomainMatcher::new();
            add_domain(&mut matcher, &format!("full:{name}"), &mut assets)?;
            matcher.finish()?;
            rules.push(HostRule {
                matcher,
                target: HostTarget::Ips(vec![ip]),
            });
        }
    }
    Ok(rules)
}

fn random_padding() -> usize {
    let mut raw = [0u8; 2];
    getrandom::fill(&mut raw).map_or(0, |()| (usize::from(u16::from_be_bytes(raw)) % 201) + 100)
}

#[derive(Debug)]
struct FakePools {
    pools: Vec<Mutex<FakePool>>,
}

impl FakePools {
    fn allocate(&self, name: &str, family: Family) -> Option<(Vec<IpAddr>, u32)> {
        for pool in &self.pools {
            let mut pool = pool.lock().ok()?;
            if pool.family == family {
                return Some((vec![pool.allocate(name)?], 1));
            }
        }
        None
    }

    #[allow(dead_code)]
    fn domain_of(&self, ip: IpAddr) -> Option<String> {
        for pool in &self.pools {
            let Ok(mut pool) = pool.lock() else {
                continue;
            };
            let Some(&at) = pool.by_ip.get(&ip) else {
                continue;
            };
            let Some(slot) = pool.slots[at].as_ref() else {
                continue;
            };
            let name = slot.name.to_string();
            pool.recency(at);
            return Some(name);
        }
        None
    }
}

/// One name the pool holds: the recency order is threaded through these slots, so a hit is two index writes instead of a walk of every held name, and the name is held once where the name map, the reverse map and the queue each kept a copy.
#[derive(Debug)]
struct Slot {
    name: Arc<str>,
    ip: IpAddr,
    prev: Option<usize>,
    next: Option<usize>,
}

#[derive(Debug)]
struct FakePool {
    family: Family,
    base: u128,
    rooms: u32,
    lru_size: usize,
    by_name: HashMap<Arc<str>, usize>,
    by_ip: HashMap<IpAddr, usize>,
    slots: Vec<Option<Slot>>,
    free: Vec<usize>,
    /// The two ends of the recency list: `head` is the name that has gone longest without a hit, so an eviction is one read, and `tail` is where the newest name links.
    head: Option<usize>,
    tail: Option<usize>,
}

impl FakePool {
    fn allocate(&mut self, name: &str) -> Option<IpAddr> {
        if let Some(&at) = self.by_name.get(name) {
            let ip = self.slots[at].as_ref()?.ip;
            self.recency(at);
            return Some(ip);
        }
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .ok()?
            .as_millis();
        self.place(name, now)
    }

    /// The candidate walk from a given instant: the pool's own clock reads it, and the oracle beside this type is handed the same instant so the two search from one place.
    fn place(&mut self, name: &str, now: u128) -> Option<IpAddr> {
        let span = 1u128.checked_shl(self.rooms).unwrap_or(u128::MAX);
        let mut candidate = self.base.wrapping_add(now % span);
        for _ in 0..span {
            let ip = self.ip(candidate);
            if !self.by_ip.contains_key(&ip) {
                // The oldest name makes room before the new one is linked, so the pool holds exactly `lru_size` names and evicts the one the queue's front would have.
                if self.by_name.len() >= self.lru_size
                    && let Some(old) = self.head
                {
                    self.unlink(old);
                    if let Some(slot) = self.slots[old].take() {
                        self.by_name.remove(&slot.name);
                        self.by_ip.remove(&slot.ip);
                        self.free.push(old);
                    }
                }
                self.hold(name, ip);
                return Some(ip);
            }
            candidate = candidate.wrapping_add(1);
            if candidate >= self.base.wrapping_add(span) {
                candidate = self.base;
            }
        }
        None
    }

    fn ip(&self, value: u128) -> IpAddr {
        match self.family {
            Family::A => IpAddr::V4(Ipv4Addr::from(value as u32)),
            Family::Aaaa => IpAddr::V6(Ipv6Addr::from(value)),
        }
    }

    /// Writes the name and its answer into the slot a freed one left behind, or appends one, and links it at the newest end: the name is one allocation, shared by the map's key and the slot rather than copied into three.
    fn hold(&mut self, name: &str, ip: IpAddr) {
        let held: Arc<str> = Arc::from(name);
        let slot = Slot {
            name: Arc::clone(&held),
            ip,
            prev: None,
            next: None,
        };
        let at = if let Some(at) = self.free.pop() {
            self.slots[at] = Some(slot);
            at
        } else {
            self.slots.push(Some(slot));
            self.slots.len() - 1
        };
        self.by_name.insert(held, at);
        self.by_ip.insert(ip, at);
        self.link(at);
    }

    /// The hit: unlink and relink at the newest end, which is what the queue's find-then-push did in one walk over every held name.
    fn recency(&mut self, at: usize) {
        self.unlink(at);
        self.link(at);
    }

    fn unlink(&mut self, at: usize) {
        let Some(slot) = self.slots[at].as_ref() else {
            return;
        };
        let (prev, next) = (slot.prev, slot.next);
        match prev {
            Some(older) => {
                if let Some(slot) = self.slots[older].as_mut() {
                    slot.next = next;
                }
            }
            None => self.head = next,
        }
        match next {
            Some(newer) => {
                if let Some(slot) = self.slots[newer].as_mut() {
                    slot.prev = prev;
                }
            }
            None => self.tail = prev,
        }
    }

    fn link(&mut self, at: usize) {
        let before = self.tail;
        if let Some(slot) = self.slots[at].as_mut() {
            slot.prev = before;
            slot.next = None;
        }
        match before {
            Some(older) => {
                if let Some(slot) = self.slots[older].as_mut() {
                    slot.next = Some(at);
                }
            }
            None => self.head = Some(at),
        }
        self.tail = Some(at);
    }
}

fn parse_fake(
    value: Option<&Json>,
    needed: bool,
    strategy: Strategy,
) -> Result<Option<FakePools>, String> {
    let value = value.filter(|value| !matches!(value, Json::Null));
    if value.is_none() && !needed {
        return Ok(None);
    }
    let (default_v4, default_v6) = match strategy {
        Strategy::V4 => (true, false),
        Strategy::V6 => (false, true),
        Strategy::Both | Strategy::System => (true, true),
    };
    let mut wanted = Vec::new();
    match value {
        Some(Json::Obj(pairs)) if !pairs.is_empty() => wanted.push(value.expect("checked")),
        Some(Json::Obj(_)) | None => {}
        Some(Json::Arr(items)) => wanted.extend(items.iter()),
        Some(_) => return Err("dns: fakeDns is not an object or array".into()),
    }
    if wanted.is_empty() {
        if default_v4 {
            wanted.push(&Json::Null);
        }
        if default_v6 {
            wanted.push(&Json::Null);
        }
    }
    let mut pools = Vec::new();
    let mut only_v4 = false;
    let mut only_v6 = false;
    for item in wanted {
        let (pool, size) = match item {
            Json::Null => {
                let single = default_v4 != default_v6;
                let (pool, size) = if default_v4 && !only_v4 {
                    only_v4 = true;
                    (
                        FAKE_V4_POOL,
                        if single {
                            FAKE_SINGLE_POOL_SIZE
                        } else {
                            FAKE_DOUBLE_POOL_SIZE
                        },
                    )
                } else if default_v6 && !only_v6 {
                    only_v6 = true;
                    (
                        FAKE_V6_POOL,
                        if single {
                            FAKE_SINGLE_POOL_SIZE
                        } else {
                            FAKE_DOUBLE_POOL_SIZE
                        },
                    )
                } else {
                    (FAKE_V4_POOL, FAKE_DOUBLE_POOL_SIZE)
                };
                (pool.to_owned(), size as usize)
            }
            Json::Obj(_) => (
                item.get("ipPool")
                    .and_then(Json::as_str)
                    .unwrap_or(FAKE_V4_POOL)
                    .to_owned(),
                item.get("poolSize")
                    .and_then(Json::as_u32)
                    .unwrap_or(FAKE_SINGLE_POOL_SIZE) as usize,
            ),
            _ => return Err("dns: fakeDns pool is not an object".into()),
        };
        if size == 0 {
            return Err(format!("dns: fakeDns pool `{pool}` has no size"));
        }
        let (base, prefix) = parse_cidr(&pool)?;
        let bits = if base.is_ipv4() { 32 } else { 128 };
        let rooms = bits - prefix;
        if rooms < 128 && (size as u128) >= (1u128 << rooms) {
            return Err(format!(
                "dns: fakeDns LRU size is bigger than subnet `{pool}`"
            ));
        }
        pools.push(Mutex::new(FakePool {
            family: if base.is_ipv4() {
                Family::A
            } else {
                Family::Aaaa
            },
            base: match base {
                IpAddr::V4(ip) => u32::from(ip) as u128,
                IpAddr::V6(ip) => u128::from(ip),
            },
            rooms,
            lru_size: size,
            by_name: HashMap::new(),
            by_ip: HashMap::new(),
            slots: Vec::new(),
            free: Vec::new(),
            head: None,
            tail: None,
        }));
    }
    Ok(Some(FakePools { pools }))
}

fn parse_cidr(text: &str) -> Result<(IpAddr, u32), String> {
    let (address, prefix) = text
        .split_once('/')
        .ok_or_else(|| format!("dns: `{text}` is not a CIDR"))?;
    let address: IpAddr = address
        .parse()
        .map_err(|_| format!("dns: `{text}` is not a CIDR"))?;
    let prefix: u32 = prefix
        .parse()
        .map_err(|_| format!("dns: `{text}` is not a CIDR"))?;
    let bits = if address.is_ipv4() { 32 } else { 128 };
    if prefix > bits {
        return Err(format!("dns: `{text}` prefix is past {bits}"));
    }
    let base = match address {
        IpAddr::V4(ip) => {
            let mask = if prefix == 0 {
                0
            } else {
                u32::MAX << (32 - prefix)
            };
            IpAddr::V4(Ipv4Addr::from(u32::from(ip) & mask))
        }
        IpAddr::V6(ip) => {
            let mask = if prefix == 0 {
                0
            } else {
                u128::MAX << (128 - prefix)
            };
            IpAddr::V6(Ipv6Addr::from(u128::from(ip) & mask))
        }
    };
    Ok((base, prefix))
}

static INSTALLED: Mutex<Option<Arc<Resolver>>> = Mutex::new(None);

/// Build the resolver a root config names and make it the one the relay's own
/// name lookups use. Called before the first inbound opens.
pub(crate) fn install(root: &Json) -> Result<(), String> {
    let resolver = match Resolver::from_root(root)? {
        Some(resolver) => Some(resolver),
        None => Resolver::from_tun(root)?,
    }
    .map(Arc::new);
    *INSTALLED
        .lock()
        .map_err(|_| "dns: the resolver lock is poisoned".to_owned())? = resolver;
    Ok(())
}

pub(crate) fn installed() -> Option<Arc<Resolver>> {
    INSTALLED.lock().ok().and_then(|held| held.clone())
}

#[cfg(test)]
mod resolver_tests {
    use super::*;
    use ferrox_core::dns::{ip_answer, parse_query};
    use std::sync::atomic::{AtomicUsize, Ordering};

    fn root(text: &str) -> Json {
        crate::json::parse(text).expect("config")
    }

    fn tun_root(mode: &str, address: &str) -> Json {
        root(&format!(
            r#"{{"inbounds":[{{"protocol":"tun","settings":{{"dns_mode":"{mode}","dns_address":["{address}"]}}}}]}}"#
        ))
    }

    #[test]
    fn a_tun_hijack_names_the_resolver_its_address_uses() {
        let resolver = Resolver::from_tun(&tun_root("hijack", "192.0.2.53"))
            .expect("config")
            .expect("resolver");
        assert_eq!(resolver.servers.len(), 1);
        let server = &resolver.servers[0];
        assert!(server.local_dial);
        assert!(server.skip_fallback);
        assert_eq!(
            server.endpoint.as_ref().expect("endpoint").host,
            "192.0.2.53"
        );
        assert_eq!(server.endpoint.as_ref().expect("endpoint").port, 53);
    }

    #[test]
    fn a_tun_without_hijack_names_no_resolver() {
        assert!(
            Resolver::from_tun(&tun_root("system", "192.0.2.53"))
                .expect("config")
                .is_none()
        );
    }

    #[test]
    fn a_root_dns_block_wins_over_a_tun_hijack() {
        let config = root(
            r#"{"dns":{"servers":["192.0.2.54"]},"inbounds":[{"protocol":"tun","settings":{"dns_mode":"hijack","dns_address":["192.0.2.53"]}}]}"#,
        );
        let resolver = Resolver::from_root(&config)
            .expect("config")
            .expect("resolver");
        assert_eq!(resolver.servers.len(), 1);
        assert_eq!(
            resolver.servers[0]
                .endpoint
                .as_ref()
                .expect("endpoint")
                .host,
            "192.0.2.54"
        );
    }

    #[test]
    fn install_takes_the_resolver_from_a_tun_hijack() {
        if !crate::conn::in_a_quiet_process(
            "dnsapp::resolver_tests::install_takes_the_resolver_from_a_tun_hijack",
        ) {
            return;
        }
        install(&tun_root("hijack", "192.0.2.53")).expect("installs");
        let resolver = installed().expect("a resolver from the hijacking inbound");
        assert!(resolver.servers[0].local_dial);
    }

    #[test]
    fn a_domain_edge_resolves_through_the_installed_local_resolver() {
        if !crate::conn::in_a_quiet_process(
            "dnsapp::resolver_tests::a_domain_edge_resolves_through_the_installed_local_resolver",
        ) {
            return;
        }
        let socket = std::net::UdpSocket::bind("127.0.0.1:0").expect("bind");
        socket
            .set_read_timeout(Some(Duration::from_secs(5)))
            .expect("timeout");
        let port = socket.local_addr().expect("addr").port();
        let seen = Arc::new(AtomicUsize::new(0));
        let count = Arc::clone(&seen);
        std::thread::spawn(move || {
            let mut buf = [0u8; 512];
            let (len, peer) = socket.recv_from(&mut buf).expect("query");
            count.fetch_add(1, Ordering::SeqCst);
            let question = parse_query(&buf[..len]).expect("question");
            let answer = ip_answer(&question, 0, 120, &[vec![192, 0, 2, 7]]).expect("answer");
            socket.send_to(&answer, peer).expect("reply");
        });
        let resolver = Arc::new(
            Resolver::from_root(&root(&format!(
                r#"{{"dns":{{"queryStrategy":"UseIPv4","servers":["udp+local://127.0.0.1:{port}"]}}}}"#
            )))
            .expect("resolver")
            .expect("configured"),
        );
        *INSTALLED.lock().expect("lock") = Some(Arc::clone(&resolver));
        let addrs = crate::proxy::resolve_edge_addrs("edge.test", 443).expect("resolves");
        assert_eq!(addrs, vec![SocketAddr::from(([192, 0, 2, 7], 443))]);
        assert_eq!(seen.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn udp_answers_are_cached_per_family() {
        let socket = std::net::UdpSocket::bind("127.0.0.1:0").expect("bind");
        socket
            .set_read_timeout(Some(Duration::from_secs(5)))
            .expect("timeout");
        let port = socket.local_addr().expect("addr").port();
        let seen = Arc::new(AtomicUsize::new(0));
        let count = Arc::clone(&seen);
        std::thread::spawn(move || {
            let mut buf = [0u8; 512];
            for _ in 0..2 {
                let (len, peer) = socket.recv_from(&mut buf).expect("query");
                count.fetch_add(1, Ordering::SeqCst);
                let question = parse_query(&buf[..len]).expect("question");
                let records = match question.qtype {
                    28 => vec![vec![
                        0x20, 1, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1,
                    ]],
                    _ => vec![vec![192, 0, 2, 1]],
                };
                let answer = ip_answer(&question, 0, 120, &records).expect("answer");
                socket.send_to(&answer, peer).expect("reply");
            }
        });
        let resolver = Arc::new(
            Resolver::from_root(&root(&format!(
                r#"{{"dns":{{"servers":["udp://127.0.0.1:{port}"]}}}}"#
            )))
            .expect("resolver")
            .expect("configured"),
        );
        let (first, ttl) = resolver.lookup("example.com").expect("first");
        assert_eq!(ttl, 120);
        assert_eq!(first.len(), 2);
        let (second, _) = resolver.lookup("example.com").expect("cached");
        assert_eq!(second, first);
        assert_eq!(seen.load(Ordering::SeqCst), 2);
    }

    #[test]
    fn a_script_server_answers_from_that_server_alone() {
        let socket = std::net::UdpSocket::bind("127.0.0.1:0").expect("bind");
        socket
            .set_read_timeout(Some(Duration::from_secs(5)))
            .expect("timeout");
        let port = socket.local_addr().expect("addr").port();
        std::thread::spawn(move || {
            let mut buf = [0u8; 512];
            let (len, peer) = socket.recv_from(&mut buf).expect("query");
            let question = parse_query(&buf[..len]).expect("question");
            let answer = ip_answer(&question, 0, 60, &[vec![192, 0, 2, 9]]).expect("answer");
            socket.send_to(&answer, peer).expect("reply");
        });
        let resolver = Resolver::from_root(&root(&format!(
            r#"{{"dns":{{"servers":[{{"address":"udp://127.0.0.1:{port}","id":"primary"}}]}}}}"#
        )))
        .expect("resolver")
        .expect("configured");
        assert_eq!(
            resolver.script_query(0, "example.com", true, false, false),
            Lookup::Records(vec!["192.0.2.9".parse().unwrap()], 60)
        );
    }

    #[test]
    fn a_script_lookup_falls_through_to_the_next_server() {
        let empty = std::net::UdpSocket::bind("127.0.0.1:0").expect("bind");
        let answer = std::net::UdpSocket::bind("127.0.0.1:0").expect("bind");
        empty
            .set_read_timeout(Some(Duration::from_secs(5)))
            .expect("timeout");
        answer
            .set_read_timeout(Some(Duration::from_secs(5)))
            .expect("timeout");
        let empty_port = empty.local_addr().expect("addr").port();
        let answer_port = answer.local_addr().expect("addr").port();
        std::thread::spawn(move || {
            let mut buf = [0u8; 512];
            let (len, peer) = empty.recv_from(&mut buf).expect("query");
            let question = parse_query(&buf[..len]).expect("question");
            let reply = ip_answer(&question, 0, 60, &[]).expect("empty answer");
            empty.send_to(&reply, peer).expect("reply");
        });
        std::thread::spawn(move || {
            let mut buf = [0u8; 512];
            let (len, peer) = answer.recv_from(&mut buf).expect("query");
            let question = parse_query(&buf[..len]).expect("question");
            let reply = ip_answer(&question, 0, 60, &[vec![192, 0, 2, 9]]).expect("answer");
            answer.send_to(&reply, peer).expect("reply");
        });
        let resolver = Arc::new(
            Resolver::from_root(&root(&format!(
                r#"{{"dns":{{"servers":[{{"address":"udp://127.0.0.1:{empty_port}","id":"empty"}},{{"address":"udp://127.0.0.1:{answer_port}","id":"answer"}}]}}}}"#
            )))
            .expect("resolver")
            .expect("configured"),
        );
        assert_eq!(
            resolver.script_lookup("example.com", true, false, false),
            Lookup::Records(vec!["192.0.2.9".parse().unwrap()], 60)
        );
    }

    #[test]
    fn a_cache_hit_copies_only_the_answer_vector() {
        let socket = std::net::UdpSocket::bind("127.0.0.1:0").expect("bind");
        socket
            .set_read_timeout(Some(Duration::from_secs(5)))
            .expect("timeout");
        let port = socket.local_addr().expect("addr").port();
        std::thread::spawn(move || {
            let mut buf = [0u8; 512];
            let (len, peer) = socket.recv_from(&mut buf).expect("query");
            let question = parse_query(&buf[..len]).expect("question");
            let answer = ip_answer(&question, 0, 120, &[vec![192, 0, 2, 1]]).expect("answer");
            socket.send_to(&answer, peer).expect("reply");
        });
        let resolver = Arc::new(
            Resolver::from_root(&root(&format!(
                r#"{{"dns":{{"queryStrategy":"UseIP4","servers":["udp://127.0.0.1:{port}"]}}}}"#
            )))
            .expect("resolver")
            .expect("configured"),
        );
        resolver.lookup("example.com").expect("warm");
        let (answer, counts) = ferrox_core::alloc_count::measure(|| resolver.lookup("example.com"));
        assert_eq!(
            answer.expect("cached").0,
            vec!["192.0.2.1".parse::<IpAddr>().unwrap()]
        );
        assert_eq!(
            counts.allocs, 2,
            "the order vector and the cached answer clone; the key and the used flags are borrowed or on the stack"
        );
    }

    #[test]
    fn hosts_answer_without_a_network_query() {
        let resolver = Arc::new(
            Resolver::from_root(&root(
            r#"{"dns":{"servers":["localhost"],"hosts":{"example.com":["10.0.0.1","2001:db8::1"]}}}"#,
        ))
                .expect("resolver")
                .expect("configured"),
        );
        let (ips, ttl) = resolver.lookup("example.com").expect("hosts");
        assert_eq!(ttl, 10);
        assert_eq!(ips.len(), 2);
        assert!(ips.contains(&"10.0.0.1".parse().unwrap()));
    }

    #[test]
    fn a_script_query_asks_only_for_the_families_it_names() {
        let resolver = Arc::new(
            Resolver::from_root(&root(
                r#"{"dns":{"servers":["localhost"],"hosts":{"example.com":["10.0.0.1","2001:db8::1"]}}}"#,
            ))
            .expect("resolver")
            .expect("configured"),
        );
        assert_eq!(
            resolver
                .lookup_families("example.com", false, true, false)
                .unwrap()
                .0,
            vec!["2001:db8::1".parse::<IpAddr>().unwrap()]
        );
        assert_eq!(
            resolver
                .lookup_families("example.com", true, false, false)
                .unwrap()
                .0,
            vec!["10.0.0.1".parse::<IpAddr>().unwrap()]
        );
        assert!(
            resolver
                .lookup_families("example.com", false, false, false)
                .is_none()
        );
    }

    #[test]
    fn fake_pools_allocate_and_reverse_both_families() {
        let resolver = Arc::new(
            Resolver::from_root(&root(
            r#"{"dns":{"servers":["fakedns"],"queryStrategy":"UseIP"},"fakeDns":{"ipPool":"198.18.0.0/15","poolSize":32768}}"#,
        ))
                .expect("resolver")
                .expect("configured"),
        );
        let (ips, ttl) = resolver
            .lookup_families("example.com", true, true, true)
            .expect("fake");
        assert_eq!(ttl, 1);
        assert!(ips.iter().all(std::net::IpAddr::is_ipv4));
        assert_eq!(resolver.domain_of(ips[0]).as_deref(), Some("example.com"));
        let again = resolver
            .lookup_families("example.com", true, true, true)
            .expect("stable");
        assert_eq!(again.0, ips);
    }

    #[test]
    fn an_empty_fake_pool_follows_the_query_strategy() {
        let resolver = Arc::new(
            Resolver::from_root(&root(
                r#"{"dns":{"servers":["fakedns"],"queryStrategy":"UseIPv6"},"fakeDns":{}}"#,
            ))
            .expect("resolver")
            .expect("configured"),
        );
        let (ips, _) = resolver
            .lookup_families("example.com", false, true, true)
            .expect("fake");
        assert!(ips.iter().all(std::net::IpAddr::is_ipv6));
    }

    /// The pool as it stood: three copies of each name and a queue walked on every hit. Kept as the oracle the slot list answers to — the same address for the same name, the same eviction, the same recency order — with the instant handed in so both search from the same place.
    struct QueuePool {
        family: Family,
        base: u128,
        rooms: u32,
        lru_size: usize,
        by_name: std::collections::HashMap<String, IpAddr>,
        by_ip: std::collections::HashMap<IpAddr, String>,
        order: std::collections::VecDeque<String>,
    }

    impl QueuePool {
        fn new(family: Family, base: u128, rooms: u32, lru_size: usize) -> Self {
            Self {
                family,
                base,
                rooms,
                lru_size,
                by_name: std::collections::HashMap::new(),
                by_ip: std::collections::HashMap::new(),
                order: std::collections::VecDeque::new(),
            }
        }

        fn allocate(&mut self, name: &str, now: u128) -> Option<IpAddr> {
            if let Some(ip) = self.by_name.get(name).copied() {
                self.touch(name);
                return Some(ip);
            }
            self.place(name, now)
        }

        fn place(&mut self, name: &str, now: u128) -> Option<IpAddr> {
            let span = 1u128.checked_shl(self.rooms).unwrap_or(u128::MAX);
            let mut candidate = self.base.wrapping_add(now % span);
            for _ in 0..span {
                let ip = self.ip(candidate);
                if !self.by_ip.contains_key(&ip) {
                    if self.order.len() >= self.lru_size
                        && let Some(old) = self.order.pop_front()
                        && let Some(ip) = self.by_name.remove(&old)
                    {
                        self.by_ip.remove(&ip);
                    }
                    self.by_name.insert(name.to_owned(), ip);
                    self.by_ip.insert(ip, name.to_owned());
                    self.order.push_back(name.to_owned());
                    return Some(ip);
                }
                candidate = candidate.wrapping_add(1);
                if candidate >= self.base.wrapping_add(span) {
                    candidate = self.base;
                }
            }
            None
        }

        fn ip(&self, value: u128) -> IpAddr {
            match self.family {
                Family::A => IpAddr::V4(Ipv4Addr::from(value as u32)),
                Family::Aaaa => IpAddr::V6(Ipv6Addr::from(value)),
            }
        }

        fn touch(&mut self, name: &str) {
            if let Some(at) = self.order.iter().position(|held| held == name) {
                self.order.remove(at);
            }
            self.order.push_back(name.to_owned());
        }
    }

    fn a_pool(lru_size: usize) -> FakePool {
        FakePool {
            family: Family::A,
            base: u128::from(u32::from(Ipv4Addr::new(198, 18, 0, 0))),
            rooms: 17,
            lru_size,
            by_name: HashMap::new(),
            by_ip: HashMap::new(),
            slots: Vec::new(),
            free: Vec::new(),
            head: None,
            tail: None,
        }
    }

    /// The same pool's first family, rooms and bound, in the queue form the oracle keeps.
    fn a_queue(lru_size: usize) -> QueuePool {
        QueuePool::new(
            Family::A,
            u128::from(u32::from(Ipv4Addr::new(198, 18, 0, 0))),
            17,
            lru_size,
        )
    }

    /// The recency order read out of the slot list, oldest first: the queue's own order, walked from the head.
    fn recency(pool: &FakePool) -> Vec<String> {
        let mut out = Vec::new();
        let mut at = pool.head;
        while let Some(slot) = at
            .and_then(|index| pool.slots.get(index))
            .and_then(Option::as_ref)
        {
            out.push(slot.name.to_string());
            at = slot.next;
        }
        out
    }

    fn fold_ip(ip: IpAddr) -> u32 {
        match ip {
            IpAddr::V4(v4) => u32::from(v4),
            IpAddr::V6(v6) => {
                let [a, b, c, d, ..] = v6.octets();
                u32::from_be_bytes([a, b, c, d])
            }
        }
    }

    /// The slot pool is the queue pool at every request: three thousand draws over two hundred names on a pool of sixty-four, every address, every eviction and the whole recency order compared step for step.
    #[test]
    fn the_slot_pool_is_the_queue_pool_at_every_request() {
        let mut word = 0x9e37_79b9_7f4a_7c15_u64;
        let mut draw = move || {
            word ^= word << 13;
            word ^= word >> 7;
            word ^= word << 17;
            word
        };
        let mut slots = a_pool(64);
        let mut queue = a_queue(64);
        for step in 0..3_000u32 {
            let value = draw();
            let name = format!("n{}", value % 200);
            let now = u128::from(value >> 20) % 131_072;
            let (mine, theirs) = if slots.by_name.contains_key(name.as_str()) {
                (slots.allocate(&name), queue.allocate(&name, now))
            } else {
                (slots.place(&name, now), queue.place(&name, now))
            };
            assert_eq!(mine, theirs, "step {step}: {name} at {now}");
            assert_eq!(slots.by_name.len(), queue.by_name.len(), "step {step}");
            assert_eq!(
                recency(&slots),
                queue.order.iter().cloned().collect::<Vec<_>>(),
                "step {step}: the recency order"
            );
        }
        assert_eq!(slots.by_name.len(), 64, "the pool filled to its bound");
        assert_eq!(
            slots.slots.iter().flatten().count(),
            64,
            "one slot per held name, and no more"
        );
        assert!(slots.free.is_empty(), "every freed slot taken back");
    }

    /// The hit the queue made most expensive: the name at the back of a full pool, which its `position` walk reached only after every other name, and which it then copied anew. The slot list unlinks it and links it back, and allocates nothing.
    #[test]
    fn a_fake_hit_allocates_nothing() {
        let names: Vec<String> = (0..4096).map(|i| format!("held{i}")).collect();
        let mut pool = a_pool(4096);
        for (step, name) in names.iter().enumerate() {
            assert!(pool.place(name, step as u128 * 7).is_some(), "{name}");
        }
        assert_eq!(pool.by_name.len(), 4096, "every name held");
        assert_eq!(recency(&pool)[0], names[0], "the first name is the oldest");
        let last = &names[4095];
        let (answer, counts) = ferrox_core::alloc_count::measure(|| pool.allocate(last));
        assert_eq!(answer, Some(IpAddr::V4(Ipv4Addr::new(198, 18, 111, 249))));
        assert_eq!(counts.allocs, 0, "a hit takes no buffer: {counts:?}");
        assert_eq!(counts.bytes, 0);
        assert_eq!(counts.zeroed, 0);
        assert_eq!(recency(&pool)[0], names[0], "and the order is unmoved");
        let mut pool = a_pool(4096);
        for (step, name) in names.iter().enumerate() {
            assert!(pool.place(name, step as u128 * 7).is_some(), "{name}");
        }
        let (_, counts) = ferrox_core::alloc_count::measure(|| pool.allocate(&names[0]));
        assert_eq!(
            counts.allocs, 0,
            "a hit on the oldest takes none either: {counts:?}"
        );
        assert_eq!(recency(&pool)[4095], names[0], "and it becomes the newest");
    }

    /// A name is held once: the allocator says one buffer for it, where the queue form kept a copy in each of its two maps and a third in the queue.
    #[test]
    fn a_fake_name_is_held_once() {
        let mut pool = a_pool(16);
        for (step, name) in ["a", "b"].iter().enumerate() {
            assert!(pool.place(name, step as u128).is_some(), "{name}");
        }
        let (_, counts) = ferrox_core::alloc_count::measure(|| pool.place("c", 2));
        assert_eq!(counts.allocs, 1, "the name's own buffer: {counts:?}");
    }

    /// The queue's hit, and nothing else: sixty-four hits on the name at the back of a four-thousand-name pool — the longest its walk can be — with each answer folded into a pinned `u32` so the walk cannot be folded away.
    #[test]
    fn the_queue_hit_costs_the_held_names() {
        let names: Vec<String> = (0..4096).map(|i| format!("held{i}")).collect();
        let mut queue = a_queue(4096);
        for (step, name) in names.iter().enumerate() {
            assert!(queue.place(name, step as u128 * 7).is_some(), "{name}");
        }
        let mut fold: u32 = 0;
        for _ in 0..64 {
            let ip = queue.allocate(&names[4095], 0).expect("a held name");
            fold = fold.wrapping_mul(31).wrapping_add(fold_ip(ip));
        }
        assert_eq!(fold, 0x7824_6400, "sixty-four hits on the back name");
    }

    /// The same sixty-four hits on the same pool through the slot list: the queue's walk is two index writes, so the fold is the same answer for a constant cost.
    #[test]
    fn the_slot_hit_costs_two_index_writes() {
        let names: Vec<String> = (0..4096).map(|i| format!("held{i}")).collect();
        let mut pool = a_pool(4096);
        for (step, name) in names.iter().enumerate() {
            assert!(pool.place(name, step as u128 * 7).is_some(), "{name}");
        }
        let mut fold: u32 = 0;
        for _ in 0..64 {
            let ip = pool.allocate(&names[4095]).expect("a held name");
            fold = fold.wrapping_mul(31).wrapping_add(fold_ip(ip));
        }
        assert_eq!(fold, 0x7824_6400, "the same sixty-four answers");
    }

    #[test]
    fn hosts_rcode_is_an_answer_and_is_not_sent_to_a_server() {
        let resolver = Arc::new(
            Resolver::from_root(&root(
            r##"{"dns":{"servers":["localhost"],"hosts":{"blocked.test":"#3","empty.test":"#0"}}}"##,
        ))
                .expect("resolver")
                .expect("configured"),
        );
        assert_eq!(resolver.lookup_result("blocked.test"), Lookup::Rcode(3));
        assert_eq!(resolver.lookup_result("empty.test"), Lookup::Empty);
        assert!(resolver.lookup("blocked.test").is_none());
    }

    #[test]
    fn hosts_replace_a_domain_then_answer_its_ips() {
        let resolver = Arc::new(
            Resolver::from_root(&root(
            r#"{"dns":{"servers":["localhost"],"hosts":{"alias.test":"target.test","target.test":["10.0.0.9"]}}}"#,
        ))
                .expect("resolver")
                .expect("configured"),
        );
        let (ips, ttl) = resolver.lookup("alias.test").expect("alias");
        assert_eq!(ttl, 10);
        assert_eq!(ips, vec!["10.0.0.9".parse::<IpAddr>().unwrap()]);
    }

    #[test]
    fn expected_ips_filter_an_answer_and_fall_to_the_next_server() {
        let first = std::net::UdpSocket::bind("127.0.0.1:0").expect("first bind");
        let second = std::net::UdpSocket::bind("127.0.0.1:0").expect("second bind");
        for (socket, ip) in [
            (first.try_clone().expect("first clone"), [192, 0, 2, 1]),
            (second.try_clone().expect("second clone"), [198, 51, 100, 1]),
        ] {
            socket
                .set_read_timeout(Some(Duration::from_secs(5)))
                .expect("timeout");
            std::thread::spawn(move || {
                let mut buf = [0u8; 512];
                let (len, peer) = socket.recv_from(&mut buf).expect("query");
                let question = parse_query(&buf[..len]).expect("question");
                let answer = ip_answer(&question, 0, 60, &[ip.to_vec()]).expect("answer");
                socket.send_to(&answer, peer).expect("reply");
            });
        }
        let first_port = first.local_addr().expect("first addr").port();
        let second_port = second.local_addr().expect("second addr").port();
        let resolver = Arc::new(
            Resolver::from_root(&root(&format!(
                r#"{{"dns":{{"queryStrategy":"UseIP4","servers":[
                {{"address":"udp://127.0.0.1:{first_port}","expectedIPs":["198.51.100.0/24"]}},
                {{"address":"udp://127.0.0.1:{second_port}","expectedIPs":["198.51.100.0/24"]}}
            ]}}}}"#
            )))
            .expect("resolver")
            .expect("configured"),
        );
        let (ips, _) = resolver.lookup("example.com").expect("filtered");
        assert_eq!(ips, vec!["198.51.100.1".parse::<IpAddr>().unwrap()]);
    }

    #[test]
    fn an_expected_star_narrows_to_the_matching_addresses_first() {
        let socket = std::net::UdpSocket::bind("127.0.0.1:0").expect("bind");
        socket
            .set_read_timeout(Some(Duration::from_secs(5)))
            .expect("timeout");
        let port = socket.local_addr().expect("addr").port();
        std::thread::spawn(move || {
            let mut buf = [0u8; 512];
            let (len, peer) = socket.recv_from(&mut buf).expect("query");
            let question = parse_query(&buf[..len]).expect("question");
            let answer = ip_answer(
                &question,
                0,
                60,
                &[vec![198, 51, 100, 1], vec![192, 0, 2, 1]],
            )
            .expect("answer");
            socket.send_to(&answer, peer).expect("reply");
        });
        let resolver = Arc::new(
            Resolver::from_root(&root(&format!(
                r#"{{"dns":{{"queryStrategy":"UseIP4","servers":[
                {{"address":"udp://127.0.0.1:{port}","expectedIPs":["*","198.51.100.0/24"]}}
            ]}}}}"#
            )))
            .expect("resolver")
            .expect("configured"),
        );
        let (ips, _) = resolver.lookup("example.com").expect("prior");
        assert_eq!(ips, vec!["198.51.100.1".parse::<IpAddr>().unwrap()]);
    }

    #[test]
    fn a_server_rcode_is_cached_as_an_answer() {
        let socket = std::net::UdpSocket::bind("127.0.0.1:0").expect("bind");
        socket
            .set_read_timeout(Some(Duration::from_secs(5)))
            .expect("timeout");
        let port = socket.local_addr().expect("addr").port();
        let seen = Arc::new(AtomicUsize::new(0));
        let count = Arc::clone(&seen);
        std::thread::spawn(move || {
            let mut buf = [0u8; 512];
            let (len, peer) = socket.recv_from(&mut buf).expect("query");
            count.fetch_add(1, Ordering::SeqCst);
            let question = parse_query(&buf[..len]).expect("question");
            let answer = ip_answer(&question, 3, 60, &[]).expect("answer");
            socket.send_to(&answer, peer).expect("reply");
        });
        let resolver = Arc::new(
            Resolver::from_root(&root(&format!(
                r#"{{"dns":{{"queryStrategy":"UseIP4","servers":["udp://127.0.0.1:{port}"]}}}}"#
            )))
            .expect("resolver")
            .expect("configured"),
        );
        assert_eq!(resolver.lookup_result("missing.test"), Lookup::Rcode(3));
        assert_eq!(resolver.lookup_result("missing.test"), Lookup::Rcode(3));
        assert_eq!(seen.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn hosts_plain_keys_are_full_and_tagged_keys_reach_subdomains() {
        let resolver = Arc::new(
            Resolver::from_root(&root(
            r#"{"dns":{"servers":["localhost"],"hosts":{"example.com":["10.0.0.2"],"domain:sub.test":["10.0.0.3"]}}}"#,
        ))
                .expect("resolver")
                .expect("configured"),
        );
        assert!(resolver.lookup("example.com").is_some());
        assert!(
            resolver
                .host_lookup("www.example.com", "www.example.com", true, true)
                .is_none()
        );
        assert!(resolver.lookup("a.sub.test").is_some());
    }

    fn answer_ip(socket: &std::net::UdpSocket, ip: [u8; 4]) {
        let mut buf = [0u8; 512];
        let (len, peer) = socket.recv_from(&mut buf).expect("query");
        let question = parse_query(&buf[..len]).expect("question");
        let answer = ip_answer(&question, 0, 60, &[ip.to_vec()]).expect("answer");
        socket.send_to(&answer, peer).expect("reply");
    }

    #[test]
    fn an_rcode_falls_through_to_the_next_server() {
        let first = std::net::UdpSocket::bind("127.0.0.1:0").expect("first bind");
        let second = std::net::UdpSocket::bind("127.0.0.1:0").expect("second bind");
        let first_port = first.local_addr().expect("first addr").port();
        let second_port = second.local_addr().expect("second addr").port();
        let first_server = first.try_clone().expect("first clone");
        let second_server = second.try_clone().expect("second clone");
        std::thread::spawn(move || {
            let mut buf = [0u8; 512];
            let (len, peer) = first_server.recv_from(&mut buf).expect("query");
            let question = parse_query(&buf[..len]).expect("question");
            let answer = ip_answer(&question, 3, 60, &[]).expect("answer");
            first_server.send_to(&answer, peer).expect("reply");
        });
        std::thread::spawn(move || answer_ip(&second_server, [198, 51, 100, 1]));
        let resolver = Arc::new(
            Resolver::from_root(&root(&format!(
                r#"{{"dns":{{"queryStrategy":"UseIP4","servers":[
                    "udp://127.0.0.1:{first_port}",
                    "udp://127.0.0.1:{second_port}"
                ]}}}}"#
            )))
            .expect("resolver")
            .expect("configured"),
        );
        assert_eq!(
            resolver.lookup("example.com"),
            Some((vec!["198.51.100.1".parse().unwrap()], 60))
        );
    }

    #[test]
    fn a_parallel_query_takes_the_first_answer() {
        let slow = std::net::UdpSocket::bind("127.0.0.1:0").expect("slow bind");
        let fast = std::net::UdpSocket::bind("127.0.0.1:0").expect("fast bind");
        let slow_port = slow.local_addr().expect("slow addr").port();
        let fast_port = fast.local_addr().expect("fast addr").port();
        let slow_server = slow.try_clone().expect("slow clone");
        let fast_server = fast.try_clone().expect("fast clone");
        std::thread::spawn(move || {
            let mut buf = [0u8; 512];
            let (len, peer) = slow_server.recv_from(&mut buf).expect("query");
            std::thread::sleep(Duration::from_secs(1));
            let question = parse_query(&buf[..len]).expect("question");
            let answer = ip_answer(&question, 0, 60, &[vec![192, 0, 2, 1]]).expect("answer");
            slow_server.send_to(&answer, peer).expect("reply");
        });
        std::thread::spawn(move || answer_ip(&fast_server, [198, 51, 100, 1]));
        let resolver = Arc::new(
            Resolver::from_root(&root(&format!(
                r#"{{"dns":{{"enableParallelQuery":true,"queryStrategy":"UseIP4","servers":[
                    "udp://127.0.0.1:{slow_port}",
                    "udp://127.0.0.1:{fast_port}"
                ]}}}}"#
            )))
            .expect("resolver")
            .expect("configured"),
        );
        assert_eq!(
            resolver.lookup("example.com"),
            Some((vec!["198.51.100.1".parse().unwrap()], 60))
        );
    }

    /// More lookups than the pool has workers still runs one query per worker: eight lookups over
    /// three servers never put four queries in flight, and the pool is the only thing that runs one.
    #[test]
    fn a_parallel_lookup_runs_on_a_pool_bounded_by_its_servers() {
        let mut ports = Vec::new();
        for _ in 0..3 {
            let socket = std::net::UdpSocket::bind("127.0.0.1:0").expect("bind");
            ports.push(socket.local_addr().expect("addr").port());
            std::thread::spawn(move || {
                let mut buf = [0u8; 512];
                while let Ok((len, peer)) = socket.recv_from(&mut buf) {
                    std::thread::sleep(Duration::from_millis(50));
                    let question = parse_query(&buf[..len]).expect("question");
                    let answer =
                        ip_answer(&question, 0, 60, &[[198, 51, 100, 1].to_vec()]).expect("answer");
                    let _ = socket.send_to(&answer, peer);
                }
            });
        }
        let servers: Vec<String> = ports
            .iter()
            .map(|port| format!(r#""udp://127.0.0.1:{port}""#))
            .collect();
        let resolver = Arc::new(
            Resolver::from_root(&root(&format!(
                r#"{{"dns":{{"enableParallelQuery":true,"queryStrategy":"UseIP4","servers":[{}]}}}}"#,
                servers.join(",")
            )))
            .expect("resolver")
            .expect("configured"),
        );
        let lookups: Vec<_> = (0..8)
            .map(|at| {
                let resolver = Arc::clone(&resolver);
                std::thread::spawn(move || resolver.lookup(&format!("n{at}.example.org")))
            })
            .collect();
        for lookup in lookups {
            assert_eq!(
                lookup.join().expect("joins"),
                Some((vec!["198.51.100.1".parse().unwrap()], 60))
            );
        }
        assert_eq!(resolver.pool_workers(), 3, "one worker per server");
        let peak = resolver.peak_queries();
        assert!(peak <= 3, "{peak} queries ran at once for 3 servers");
        assert!(peak >= 2, "the group never queried in parallel: {peak}");
    }

    #[test]
    fn a_later_policy_waits_for_the_group_before_it() {
        let first = std::net::UdpSocket::bind("127.0.0.1:0").expect("first bind");
        let second = std::net::UdpSocket::bind("127.0.0.1:0").expect("second bind");
        let first_port = first.local_addr().expect("first addr").port();
        let second_port = second.local_addr().expect("second addr").port();
        let first_server = first.try_clone().expect("first clone");
        let second_server = second.try_clone().expect("second clone");
        std::thread::spawn(move || {
            let mut buf = [0u8; 512];
            let (len, peer) = first_server.recv_from(&mut buf).expect("query");
            std::thread::sleep(Duration::from_millis(300));
            let question = parse_query(&buf[..len]).expect("question");
            let answer = ip_answer(&question, 0, 60, &[vec![192, 0, 2, 1]]).expect("answer");
            first_server.send_to(&answer, peer).expect("reply");
        });
        std::thread::spawn(move || answer_ip(&second_server, [198, 51, 100, 1]));
        let resolver = Arc::new(
            Resolver::from_root(&root(&format!(
                r#"{{"dns":{{"enableParallelQuery":true,"queryStrategy":"UseIP4","servers":[
                    {{"address":"udp://127.0.0.1:{first_port}","policyID":1}},
                    {{"address":"udp://127.0.0.1:{second_port}","policyID":2}}
                ]}}}}"#
            )))
            .expect("resolver")
            .expect("configured"),
        );
        assert_eq!(
            resolver.lookup("example.com"),
            Some((vec!["192.0.2.1".parse().unwrap()], 60))
        );
    }

    #[test]
    fn a_json_policy_is_the_reference_key() {
        let resolver = Arc::new(
            Resolver::from_root(&root(
                r#"{"dns":{"servers":[
                    {"address":"udp://192.0.2.1","tag":"same"},
                    {"address":"udp://192.0.2.2","tag":"same"},
                    {"address":"udp://192.0.2.3","tag":"other"},
                    "udp://192.0.2.4"
                ]}}"#,
            ))
            .expect("resolver")
            .expect("configured"),
        );
        let ids: Vec<u32> = resolver
            .servers
            .iter()
            .map(|server| server.policy_id)
            .collect();
        assert_eq!(ids, [1, 1, 2, 3]);
    }

    #[test]
    fn a_generated_policy_id_skips_an_explicit_one() {
        let resolver = Arc::new(
            Resolver::from_root(&root(
                r#"{"dns":{"servers":[
                    {"address":"udp://192.0.2.1","policyID":1},
                    {"address":"udp://192.0.2.2"}
                ]}}"#,
            ))
            .expect("resolver")
            .expect("configured"),
        );
        let ids: Vec<u32> = resolver
            .servers
            .iter()
            .map(|server| server.policy_id)
            .collect();
        assert_eq!(ids, [1, 2], "the reserved id is not handed out again");
    }

    #[test]
    fn a_nameserver_tag_overrides_the_config_tag() {
        let resolver = Arc::new(
            Resolver::from_root(&root(
                r#"{"dns":{"tag":"dns-in","servers":[
                    {"address":"udp://192.0.2.1","tag":"server-in"},
                    {"address":"udp://192.0.2.2"}
                ]}}"#,
            ))
            .expect("resolver")
            .expect("configured"),
        );
        assert_eq!(resolver.servers[0].tag.as_deref(), Some("server-in"));
        assert_eq!(resolver.servers[1].tag.as_deref(), Some("dns-in"));
    }

    #[test]
    fn a_nameserver_id_is_what_the_script_table_exposes() {
        let resolver = Resolver::from_root(&root(
            r#"{"dns":{"servers":[
                {"address":"udp://192.0.2.1","id":"primary","tag":"server-in"},
                {"address":"udp://192.0.2.2"}
            ]}}"#,
        ))
        .expect("resolver")
        .expect("configured");
        assert_eq!(
            resolver.script_servers(),
            [("primary".to_owned(), 0), (String::new(), 1)]
        );
    }

    #[test]
    fn the_local_spellings_and_doq_keep_the_direct_dial() {
        for address in ["tcp+local://192.0.2.1", "https+local://192.0.2.1"] {
            let (_, _, _, _, local) = parse_address(address, None).expect("address");
            assert!(local, "{address} is a local dial");
        }
        for address in ["tcp://192.0.2.1", "https://192.0.2.1"] {
            let (_, _, _, _, local) = parse_address(address, None).expect("address");
            assert!(!local, "{address} rides the route");
        }
        for address in ["quic://192.0.2.1", "quic+local://192.0.2.1"] {
            let (_, _, _, _, local) = parse_address(address, None).expect("address");
            assert!(local, "{address} is the reference's direct DoQ dial");
        }
    }
}
