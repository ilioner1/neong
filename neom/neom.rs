use super::*;
use std::collections::VecDeque;
use std::sync::{Arc, atomic::{AtomicU64, AtomicUsize, Ordering::Relaxed}};
use std::time::Duration;
use tokio::task::JoinSet;
use crate::neom_score::{Samples, group};

tokio::task_local! {
    pub(crate) static MEASUREMENTS: Arc<parking_lot::Mutex<TransportMeasurements>>;
}
#[derive(Default)]
pub(crate) struct TransportMeasurements {
    latency: Samples,
    packets: Option<(usize,usize)>,
    loss_penalty: u64,
}
impl TransportMeasurements {
    pub(crate) fn observe(&mut self, rtt: Duration, packets: Option<(usize,usize)>) {
        self.latency.observe(rtt.as_millis().max(1) as u64);
        if let Some((lost,sent))=packets {
            let (old_lost,old_sent)=self.packets.unwrap_or_default();
            let delta=sent.saturating_sub(old_sent);
            if delta>0 {
                self.loss_penalty=(100*lost.saturating_sub(old_lost)/delta).min(100) as u64;
            }
            self.packets=packets;
        }
    }
}
#[derive(Default)]
pub(crate) struct Traffic {
    pub up: AtomicU64,
    pub down: AtomicU64,
    flows: AtomicUsize,
    assignments: AtomicU64,
}
pub(crate) struct Lease(pub Arc<Traffic>);
impl Drop for Lease {
    fn drop(&mut self) { self.0.flows.fetch_sub(1, Relaxed); }
}
struct Live {
    hop: MasqueHop,
    ip: IpAddr,
    h2: bool,
    samples: Samples,
    checked: Instant,
    handshake_ms: u64,
    transport: Arc<parking_lot::Mutex<TransportMeasurements>>,
    last_bytes: (u64,u64),
    last_sample: Instant,
    traffic: Arc<Traffic>,
    active: bool,
    healthy: bool,
    health_failures: u8,
    peak_bps: u64,
}
struct Candidate {
    ip: IpAddr,
    h2: bool,
    due: Instant,
    failures: u8,
}
fn candidates(first_v6: bool, prefer_h2: bool, allow_v6: bool, allow_v4: bool) -> VecDeque<Candidate> {
    let (mut v4, mut v6): (Vec<IpAddr>,Vec<IpAddr>) = include_str!("neom-peers.txt").lines()
        .map(str::trim)
        .filter(|s| !s.starts_with('#') && !s.is_empty())
        .filter_map(|s| s.parse::<IpAddr>().ok())
        .partition(IpAddr::is_ipv4);
    if allow_v6 && !allow_v4 {
        let prefix = std::env::args().find_map(|arg| {
            arg.strip_prefix("--neom-nat64=")?.parse::<std::net::Ipv6Addr>().ok()
        });
        if let Some(prefix) = prefix {
            let base = u128::from(prefix);
            if base as u32 == 0 {
                let translated = v4.iter().filter_map(|ip| match ip {
                    IpAddr::V4(v) => Some(IpAddr::V6(std::net::Ipv6Addr::from(base | u128::from(u32::from(*v))))),
                    _ => None,
                });
                // Interleave native and synthesized destinations from the start.
                let mut merged = Vec::new();
                let mut native = v6.into_iter();
                for addr in translated {
                    merged.extend(native.next());
                    merged.push(addr);
                }
                merged.extend(native);
                v6 = merged;
            }
        }
    }
    if !allow_v6 { v6.clear(); }
    if !allow_v4 { v4.clear(); }
    let (first, second) = if first_v6 { (&v6,&v4) } else { (&v4,&v6) };
    let mut out = VecDeque::new();
    let mut seen = HashSet::new();
    for i in 0..first.len().max(second.len()) {
        for h2 in [prefer_h2,!prefer_h2] {
            for &ip in [first.get(i),second.get(i)].into_iter().flatten() {
                if seen.insert((ip,h2)) {
                    out.push_back(Candidate {ip,h2,due:Instant::now(),failures:0});
                }
            }
        }
    }
    out
}
async fn measure(stack: &netstack::StackHandle) -> Result<u64> {
    let (body,elapsed) = exitloc::trace_through(stack).await?;
    if exitloc::parse_trace(&body).is_none() {
        return Err(AetherError::Other("invalid connectivity trace".into()));
    }
    Ok(elapsed.as_millis() as u64)
}
async fn open(identity: &account::Identity, ip: IpAddr, h2: bool) -> Result<Live> {
    let started = Instant::now();
    let transport: Arc<parking_lot::Mutex<TransportMeasurements>> = Arc::default();
    let hop = MEASUREMENTS.scope(Arc::clone(&transport),establish_masque(identity, SocketAddr::new(ip,443), tls::session_ech(), h2,
        if h2 { H2_TUNNEL_MTU } else { TUNNEL_MTU }, quic::MAX_DATAGRAM_SIZE, true,
        Duration::from_secs(5),"NEOM")).await?;
    let handshake_ms = started.elapsed().as_millis() as u64;
    let mut samples = Samples::default();
    samples.observe(measure(&hop.stack).await?);
    Ok(Live {hop,ip,h2,samples,handshake_ms,transport,last_bytes:(0,0),last_sample:Instant::now(),checked:Instant::now(),traffic:Arc::default(),active:false,healthy:true,health_failures:0,peak_bps:0})
}
fn regroup(paths: &mut [Live]) {
    let indices: Vec<_> = (0..paths.len()).filter(|&i| paths[i].healthy && !paths[i].hop.exit.is_finished()).collect();
    let readings: Vec<_> = indices.iter().map(|&i| paths[i].transport.lock()).collect();
    let metrics: Vec<_> = indices.iter().zip(&readings).map(|(&i,measured)| {
        let latency = if measured.latency.smoothed > 0 { &measured.latency } else { &paths[i].samples };
        (latency,paths[i].active)
    }).collect();
    let chosen: Vec<_> = group(&metrics,6).into_iter().map(|i| indices[i]).collect();
    drop(metrics);
    drop(readings);
    for (i,p) in paths.iter_mut().enumerate() { p.active = chosen.contains(&i); }
}
pub(crate) async fn run(identity: account::Identity, listeners: Listeners, family: &str) -> Result<()> {
    let first_v6 = matches!(scan_settings_from_env().1, prober::IpScan::V6);
    let mut queue = candidates(first_v6,masque_h2::enabled(),family != "v4",family != "v6");
    let cache = std::env::args().find_map(|a| a.strip_prefix("--neom-cache=").map(str::to_owned))
        .filter(|key| !key.is_empty() && key.len() <= 48 && key.bytes().all(|b| b.is_ascii_digit() || b == b'-'));
    if let (Some(key),Ok(contents)) = (&cache,std::fs::read_to_string("neom-recent")) {
        let mut lines = contents.lines();
        let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap_or_default().as_secs();
        let saved = lines.next().and_then(|s| s.parse::<u64>().ok()).unwrap_or(0);
        if lines.next()==Some(key.as_str()) && now>=saved && now-saved<3600 {
            for record in lines.take(8) {
                if let Some(pos) = queue.iter().position(|c| record==format!("{} {}",c.ip,c.h2)) {
                    let candidate = queue.remove(pos).unwrap(); queue.push_front(candidate);
                }
            }
        }
    }
    let identity = Arc::new(identity);
    log::info!("NEOM discovery started");
    let mut paths: Vec<Live> = Vec::new();
    let mut checks = JoinSet::new();
    let mut probes = JoinSet::new();
    let mut probing = HashSet::new();
    let mut flows = JoinSet::new();
    let mut tick = tokio::time::interval(Duration::from_millis(200));
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let mut scanned = 0u64;
    let mut last_stats = Instant::now();
    let mut unavailable_since: Option<Instant> = None;
    let mut served = false;
    let mut recent_results: VecDeque<String> = VecDeque::new();
    let mut successes = 0u64;
    let mut last_failure = "none";
    let mut consecutive_failures = 0u32;
    let mut scan_after = Instant::now();
    let mut last_scan_unix = 0u64;
    let mut replacements = 0u64;
    let mut last_group = HashSet::new();
    loop {
        tokio::select! {
            _ = tick.tick() => {
                paths.retain(|p| !p.hop.exit.is_finished());
                regroup(&mut paths);
                if paths.iter().any(|p| p.active) {
                    served = true;
                    unavailable_since = None;
                } else if served && unavailable_since.get_or_insert_with(Instant::now).elapsed() >= Duration::from_secs(22) {
                    return Err(AetherError::Other("NEOM all paths unavailable".into()));
                }
                if checks.is_empty() {
                    if let Some(p) = paths.iter_mut().filter(|p| p.checked.elapsed() >= Duration::from_secs(30)).min_by_key(|p| p.checked) {
                        let stack = p.hop.stack.clone();
                        let ip = p.ip;
                        p.checked = Instant::now();
                        let generation = Arc::clone(&p.traffic);
                        checks.spawn(async move {
                            let ms = tokio::time::timeout(Duration::from_secs(8),measure(&stack)).await.ok().and_then(|v| v.ok());
                            (ip,generation,ms)
                        });
                    }
                }
                // Keep at most six active sessions, two spares and two handshakes.
                if Instant::now() >= scan_after && probes.len() < 2 {
                    let pos = queue.iter().position(|c| c.due <= Instant::now() && !probing.contains(&c.ip) && !paths.iter().any(|p| p.ip==c.ip));
                    if let Some(pos) = pos {
                        let c = queue.remove(pos).unwrap();
                        probing.insert(c.ip);
                        let id = Arc::clone(&identity);
                        probes.spawn(async move {
                            let result = tokio::time::timeout(Duration::from_secs(10),open(&id,c.ip,c.h2)).await;
                            let outcome=match result {
                                Err(_) => Err("startup timeout"),
                                Ok(Ok(path)) => Ok(path),
                                Ok(Err(error)) => {
                                    let message=error.to_string().to_ascii_lowercase();
                                    Err(if message.contains("429") { "rate limited" }
                                    else if message.contains("connect-ip status 400") { "CONNECT-IP 400" }
                                    else if message.contains("cert") || message.contains("tls") { "TLS handshake" }
                                    else if message.contains("trace") || message.contains("validation") { "data-plane validation" }
                                    else if message.contains("timed out") { "startup timeout" }
                                    else if c.h2 { "H2 setup" } else { "QUIC setup" })
                                }
                            };
                            (c,outcome)
                        });
                        scanned += 1;
                        scan_after = Instant::now() + Duration::from_secs(1);
                        last_scan_unix=std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap_or_default().as_secs();
                    }
                }
                if last_stats.elapsed() >= Duration::from_secs(5) {
                    let current: HashSet<_> = paths.iter().filter(|p| p.active).map(|p| p.ip).collect();
                    replacements += last_group.difference(&current).count() as u64;
                    last_group = current;
                    let mut status = format!("scanned={} active={} standby={} changes={} last_scan_unix={last_scan_unix} failure={}\n", scanned,last_group.len(),paths.iter().filter(|p| p.healthy && !p.active).count(),replacements,last_failure);
                    status.push_str(&format!("bank=601 admitted_total={successes} pending={} queued={}\n",probes.len(),queue.len()));
                    for p in &mut paths {
                        let up = p.traffic.up.load(Relaxed);
                        let down = p.traffic.down.load(Relaxed);
                        let secs = p.last_sample.elapsed().as_secs_f64().max(0.001);
                        let up_rate = ((up - p.last_bytes.0) as f64 / secs) as u64;
                        let down_rate = ((down - p.last_bytes.1) as f64 / secs) as u64;
                        p.peak_bps = p.peak_bps.saturating_mul(15).div_ceil(16).max(up_rate+down_rate);
                        p.last_bytes = (up,down);
                        p.last_sample = Instant::now();
                        use std::fmt::Write;
                        let _ = writeln!(status,"{} {} {} trace={}ms p95={}ms jitter={}ms flows={} up={}B down={}B up_Bps={up_rate} down_Bps={down_rate} handshake_ms={}",p.ip,if p.h2 {"H2"} else {"H3"},if !p.healthy {"degraded"} else if p.active {"active"} else {"standby"},p.samples.smoothed,p.samples.p95(),p.samples.jitter,p.traffic.flows.load(Relaxed),up,down,p.handshake_ms);
                        let measured=p.transport.lock();
                        if measured.latency.smoothed > 0 {
                            let _ = writeln!(status,"  RTT smoothed={}ms min={}ms avg={}ms p95={}ms jitter={}ms",measured.latency.smoothed,measured.latency.min(),measured.latency.mean(),measured.latency.p95(),measured.latency.jitter);
                        }
                        if let Some((lost,sent))=measured.packets {
                            let _=writeln!(status,"  QUIC packets declared lost={lost} sent={sent}");
                        }
                        log::info!("NEOM path={} transport={} active={} trace_ms={} p95_ms={} jitter_ms={} flows={} up={} down={} scans={}",p.ip,if p.h2 {"h2"}else{"h3"},p.active,p.samples.smoothed,p.samples.p95(),p.samples.jitter,p.traffic.flows.load(Relaxed),p.traffic.up.load(Relaxed),p.traffic.down.load(Relaxed),scanned);
                    }
                    for record in &recent_results { status.push_str(record); }
                    if let Some(key)=cache.as_ref().filter(|_| !last_group.is_empty()) {
                        let now=std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap_or_default().as_secs();
                        let mut recent=format!("{now}\n{key}\n");
                        for p in paths.iter().filter(|p| p.active) {
                            recent.push_str(&format!("{} {}\n",p.ip,p.h2));
                        }
                        if std::fs::write("neom-recent.tmp",recent).is_ok() { let _=std::fs::rename("neom-recent.tmp","neom-recent"); }
                    }
                    if std::fs::write("neom-status.tmp",status).is_ok() {
                        let _ = std::fs::rename("neom-status.tmp","neom-status.txt");
                    }
                    last_stats=Instant::now();
                }
            }
            Some(result) = checks.join_next(), if !checks.is_empty() => {
                let (ip,generation,measurement) = result.map_err(|_| AetherError::Other("NEOM health task ended".into()))?;
                if let Some(p) = paths.iter_mut().find(|p| p.ip==ip && Arc::ptr_eq(&p.traffic,&generation)) {
                    if let Some(ms)=measurement { p.samples.observe(ms); p.healthy=true; p.health_failures=0; }
                    else { p.health_failures=p.health_failures.saturating_add(1); p.healthy=p.health_failures<2; }
                }
                paths.retain(|p| p.healthy || p.traffic.flows.load(Relaxed)>0);
                regroup(&mut paths);
            }
            Some(result) = probes.join_next(), if !probes.is_empty() => {
                let (mut candidate,path) = result.map_err(|_| AetherError::Other("NEOM probe task ended".into()))?;
                probing.remove(&candidate.ip);
                let family = if candidate.ip.is_ipv4() {"IPv4"} else {"IPv6"};
                let protocol = if candidate.h2 {"H2"} else {"H3"};
                if recent_results.len() == 12 { recent_results.pop_front(); }
                let outcome = path.as_ref().err().copied().unwrap_or("validated");
                recent_results.push_back(format!("{} {protocol} {outcome}\n",candidate.ip));
                if let Ok(path) = path {
                    successes += 1;
                    consecutive_failures=0;
                    candidate.failures=0;
                    paths.push(path);
                    regroup(&mut paths);
                    if paths.len()>8 {
                        if let Some(i)=(0..paths.len()).filter(|&i| !paths[i].active && paths[i].traffic.flows.load(Relaxed)==0).max_by_key(|&i| paths[i].samples.cost()) {
                            paths.swap_remove(i);
                        } else { paths.pop(); }
                        regroup(&mut paths);
                    }
                } else if let Err(reason)=path {
                    if !paths.iter().any(|p| p.active) {
                        log::warn!("NEOM probe failed {family}/{protocol} {reason}");
                    }
                    last_failure=reason;
                    candidate.failures=candidate.failures.saturating_add(1);
                    consecutive_failures=consecutive_failures.saturating_add(1);
                    let pause = crate::neom_score::retry_delay(consecutive_failures,reason=="rate limited",paths.iter().any(|p| p.active));
                    if pause > 1 { scan_after = scan_after.max(Instant::now()+Duration::from_secs(pause)); }
                }
                candidate.due=Instant::now()+Duration::from_secs(5u64 << candidate.failures.min(6));
                queue.push_back(candidate);
            }
            Some(_) = flows.join_next(), if !flows.is_empty() => {}
            accepted = listeners.socks.accept(), if flows.len()<256 && paths.iter().any(|p| p.active && !p.hop.exit.is_finished()) => {
                let (socket,_) = accepted.map_err(|e| AetherError::Other(format!("NEOM listener: {e}")))?;
                let Some(p) = paths.iter().filter(|p| p.active && !p.hop.exit.is_finished()).min_by_key(|p| (
                    {
                        let m=p.transport.lock();
                        let latency=if m.latency.smoothed>0 {m.latency.cost()} else {p.samples.cost()};
                        crate::neom_score::assignment_cost(p.traffic.flows.load(Relaxed),latency,m.loss_penalty,p.health_failures)
                    },
                    p.traffic.assignments.load(Relaxed))) else {continue};
                p.traffic.flows.fetch_add(1,Relaxed);
                p.traffic.assignments.fetch_add(1,Relaxed);
                let lease = Lease(Arc::clone(&p.traffic));
                let stack = p.hop.stack.clone();
                flows.spawn(async move { let _ = socks::neom_connect(socket,stack,lease).await; });
            }
        }
    }
}
