// Copyright (C) 2019-2022 The RustyBGP Authors.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//    http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or
// implied.
// See the License for the specific language governing permissions and
// limitations under the License.

use arc_swap::{ArcSwap, ArcSwapOption};
use fnv::{FnvHashMap, FnvHashSet};
use futures::stream::FuturesUnordered;
use futures::{FutureExt, Stream, StreamExt};
use std::boxed::Box;
use std::collections::hash_map::Entry::{Occupied, Vacant};
use std::convert::{From, TryFrom};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV6};
use std::ops::Deref;
use std::os::fd::AsFd;
use std::os::unix::io::{AsRawFd, RawFd};
use std::pin::Pin;
use std::str::FromStr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU8, AtomicU16, AtomicU32, AtomicU64, Ordering};
use std::time::SystemTime;
use tokio::io::AsyncWriteExt;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Notify, mpsc};
use tokio::time::Duration;
use tokio_stream::wrappers::UnboundedReceiverStream;
use tokio_util::sync::CancellationToken;

use crate::api::go_bgp_service_server::{GoBgpService, GoBgpServiceServer};

use rustybgp_packet::{self as packet, Family, HoldTime, bgp, bmp};

use crate::api;
use crate::auth;
use crate::bmp::BmpClient;
use crate::config;
use crate::convert;
use crate::error::Error;
use crate::rpki::{RpkiClient, RpkiState};
use rustybgp_kernel as kernel;
use rustybgp_table as table;
use table::PeerRole;

#[derive(Default)]
pub(super) struct MessageCounter {
    open: AtomicU64,
    update: AtomicU64,
    notification: AtomicU64,
    keepalive: AtomicU64,
    refresh: AtomicU64,
    discarded: AtomicU64,
    total: AtomicU64,
    withdraw_update: AtomicU64,
    withdraw_prefix: AtomicU64,
}

impl From<&MessageCounter> for api::Message {
    fn from(m: &MessageCounter) -> Self {
        api::Message {
            open: m.open.load(Ordering::Relaxed),
            update: m.update.load(Ordering::Relaxed),
            notification: m.notification.load(Ordering::Relaxed),
            keepalive: m.keepalive.load(Ordering::Relaxed),
            refresh: m.refresh.load(Ordering::Relaxed),
            discarded: m.discarded.load(Ordering::Relaxed),
            total: m.total.load(Ordering::Relaxed),
            withdraw_update: m.withdraw_update.load(Ordering::Relaxed),
            withdraw_prefix: m.withdraw_prefix.load(Ordering::Relaxed),
        }
    }
}

impl MessageCounter {
    // Count one received wire frame (called before validate_message splits it).
    fn sync_rx(&self, msg: &bgp::ParsedMessage) -> bool {
        let mut ret = false;
        match msg {
            bgp::ParsedMessage::Open(_) => {
                let _ = self.open.fetch_add(1, Ordering::Relaxed);
            }
            bgp::ParsedMessage::Update(bgp::ParsedUpdate::Routes {
                unreach,
                mp_unreach,
                ..
            }) => {
                self.update.fetch_add(1, Ordering::Relaxed);
                let unreach_count = unreach.as_ref().map_or(0, |s| s.entries.len())
                    + mp_unreach.as_ref().map_or(0, |s| s.entries.len());
                if unreach_count > 0 {
                    self.withdraw_update.fetch_add(1, Ordering::Relaxed);
                    self.withdraw_prefix
                        .fetch_add(unreach_count as u64, Ordering::Relaxed);
                }
            }
            bgp::ParsedMessage::Update(bgp::ParsedUpdate::EndOfRib(_)) => {
                self.update.fetch_add(1, Ordering::Relaxed);
            }
            bgp::ParsedMessage::Notification(_) => {
                ret = true;
                let _ = self.notification.fetch_add(1, Ordering::Relaxed);
            }
            bgp::ParsedMessage::Keepalive => {
                let _ = self.keepalive.fetch_add(1, Ordering::Relaxed);
            }
            bgp::ParsedMessage::RouteRefresh { .. } => {
                let _ = self.refresh.fetch_add(1, Ordering::Relaxed);
            }
        }
        self.total.fetch_add(1, Ordering::Relaxed);
        ret
    }

    // Count wire_count encoded wire frames for a transmitted message.
    fn sync_tx(&self, msg: &bgp::Message, wire_count: usize) {
        match msg {
            bgp::Message::Update(bgp::Update::Unreach { entries, .. }) => {
                self.update.fetch_add(wire_count as u64, Ordering::Relaxed);
                self.withdraw_update
                    .fetch_add(wire_count as u64, Ordering::Relaxed);
                self.withdraw_prefix
                    .fetch_add(entries.len() as u64, Ordering::Relaxed);
            }
            bgp::Message::Update(_) => {
                self.update.fetch_add(wire_count as u64, Ordering::Relaxed);
            }
            bgp::Message::Open(_) => {
                let _ = self.open.fetch_add(1, Ordering::Relaxed);
            }
            bgp::Message::Notification(_) => {
                let _ = self.notification.fetch_add(1, Ordering::Relaxed);
            }
            bgp::Message::Keepalive => {
                let _ = self.keepalive.fetch_add(1, Ordering::Relaxed);
            }
            bgp::Message::RouteRefresh { .. } => {
                let _ = self.refresh.fetch_add(1, Ordering::Relaxed);
            }
        }
        self.total.fetch_add(wire_count as u64, Ordering::Relaxed);
    }
}

mod config_file;

mod grpc;
use grpc::GrpcService;

mod peer;
pub(super) use peer::{
    DynamicPeer, GrPeerConfig, LlgrPeerConfig, PeerConfig, PeerGroup, PeerParams,
    RouteReflectorConfig,
};

mod export;
#[cfg(test)]
use export::with_llgr_stale_community;
use export::{AdjOutSink, BmpAdjOut, ExportMap, PeerExportContext};
use export::{inject_local_pref_if_absent, is_as_loop, process_nlri_change};

use crate::fsm::State as SessionState;

/// Session-scoped counters and FSM state shared between `Peer` and the active
/// `PeerSession` via `Arc`.  All fields are atomics so they can be updated by
/// the session task without taking the global lock.  Reset at the start of each
/// new BGP session; the `Arc` itself lives as long as either side holds a clone.
struct SessionAddrs {
    local: SocketAddr,
    remote_port: u16,
}

pub(super) struct PeerState {
    fsm: AtomicU8,
    peer_up_at: AtomicU64,
    peer_down_at: AtomicU64,
    remote_asn: AtomicU32,
    remote_id: AtomicU32,
    remote_holdtime: AtomicU16,
    remote_cap: ArcSwapOption<Vec<packet::Capability>>,
    session_addrs: ArcSwapOption<SessionAddrs>,
    /// Per-peer export policy override; `None` means "inherit the global export
    /// policy". Written only by gRPC handlers holding the `Global` write lock
    /// (never by `PeerSession`); read lock-free from the export hot path via
    /// `.load_full().or_else(|| self.tables.export_policy.load_full())`.
    export_policy: ArcSwapOption<table::PolicyAssignment>,
}

/// Per-peer FSM coordinator.  Created once when `local_router_id` is known
/// (inside `Global::add_peer`) and lives for the entire peer lifetime.
///
/// Bundles `PeerFsm` with the one-shot CEASE channels for both roles under a
/// single `std::sync::Mutex` so that collision detection and CEASE delivery to
/// the losing connection are atomic without touching the global `RwLock`.
pub(super) struct ConnArbiter {
    fsm: crate::fsm::PeerFsm,
    active_close_tx: Option<tokio::sync::oneshot::Sender<CloseReason>>,
    passive_close_tx: Option<tokio::sync::oneshot::Sender<CloseReason>>,
    active_join_handle: Option<tokio::task::JoinHandle<()>>,
    passive_join_handle: Option<tokio::task::JoinHandle<()>>,
}

/// Signal sent to a running connection to request shutdown.
#[derive(Clone)]
pub(super) enum CloseReason {
    /// Admin shutdown (disable_peer / shutdown_peer): the FSM handles CEASE generation.
    AdminShutdown,
    /// Direct CEASE delivery (collision resolution / delete_peer): send the given message.
    SendMessage(bgp::Message),
    /// Close the TCP connection without sending any BGP message (used for
    /// Graceful Restart: the remote peer detects the silent close and enters
    /// helper mode).
    Silent,
}

impl ConnArbiter {
    fn new(fsm: crate::fsm::PeerFsm) -> Self {
        ConnArbiter {
            fsm,
            active_close_tx: None,
            passive_close_tx: None,
            active_join_handle: None,
            passive_join_handle: None,
        }
    }

    /// Process an FSM input for the given role.
    ///
    /// Collision CEASE outputs (SendMessage to the other role) are delivered
    /// directly via the stored close_tx and are not returned to the caller.
    /// CloseConnection outputs for the other role are also dropped; the losing
    /// connection handles its own shutdown when it receives the CEASE.
    fn process(
        &mut self,
        role: crate::fsm::Role,
        input: crate::fsm::Input,
    ) -> Vec<crate::fsm::PeerFsmOutput> {
        let outputs = self.fsm.process(role, input);
        let mut result = Vec::new();
        for output in outputs {
            match output {
                crate::fsm::PeerFsmOutput::Connection(
                    out_role,
                    crate::fsm::Output::SendMessage(msg),
                ) if out_role != role => {
                    let tx = match out_role {
                        crate::fsm::Role::Active => self.active_close_tx.take(),
                        crate::fsm::Role::Passive => self.passive_close_tx.take(),
                    };
                    if let Some(tx) = tx {
                        let _ = tx.send(CloseReason::SendMessage(msg));
                    }
                }
                other => result.push(other),
            }
        }
        result
    }

    fn state(&self, role: crate::fsm::Role) -> crate::fsm::State {
        self.fsm.state(role)
    }

    pub(crate) fn fsm(&self) -> &crate::fsm::PeerFsm {
        &self.fsm
    }
}

/// Cross-session mutable state for a peer.
///
/// Holds everything that must survive individual BGP session boundaries:
/// the FSM arbiter, GR state machine, stale-route source, timers, and the
/// route export tracking map.  Lifetime: peer lifetime (from `add_peer` to
/// peer deletion).
///
/// Currently embedded in `Peer` via `Arc<Mutex<>>` so that `PeerSession::run`
/// can operate on `PeerContext` without holding the global write lock.
struct PeerContext {
    /// Shared arbiter for this peer: holds PeerFsm and collision close-channels.
    conn_arbiter: Arc<std::sync::Mutex<ConnArbiter>>,
    /// Cancels the active-connect retry loop spawned by `enable_active_connect`.
    /// Dropping the sender signals the task to exit; replaced on each reconnect.
    active_connect_cancel_tx: Option<tokio::sync::oneshot::Sender<()>>,
    /// JoinHandle for the active-connect retry task.  Stored alongside
    /// active_connect_cancel_tx so stop_bgp can await task completion.
    active_connect_join_handle: Option<tokio::task::JoinHandle<()>>,
    /// GR helper state machine; persists across sessions.
    gr_state: crate::gr::GrState,
    /// Command channel for the GR restart timer task.
    /// Send `()` to fire the timer immediately (RunNow); drop the sender to cancel silently.
    gr_restart_timer: Option<tokio::sync::oneshot::Sender<()>>,
    /// Per-family LLGR stale timers.  Dropping a sender cancels the timer silently;
    /// sending `()` fires it immediately (used on force-down while LLGR is running).
    llgr_family_timers: FnvHashMap<Family, tokio::sync::oneshot::Sender<()>>,
    /// RTC per-peer state machine; persists across sessions when GR is active.
    rtc_state: crate::rtc::RtcState,
    /// Drop to cancel the 60-second RTC EOR timer task silently.
    rtc_eor_timer: Option<tokio::sync::oneshot::Sender<()>>,
}

impl PeerContext {
    /// Cancel the GR restart timer without running the expired handler.
    /// Used when a new session is established and GR recovery proceeds normally.
    fn cancel_gr_timer(&mut self) {
        self.gr_restart_timer.take(); // drop sender = cancel
    }

    /// Cancel the RTC EOR timer silently (e.g. when EOR arrives or session drops).
    fn cancel_rtc_timer(&mut self) {
        self.rtc_eor_timer.take();
    }

    /// Cancel all per-family LLGR stale timers without running the expired handler.
    /// Used when the peer reconnects during the LLGR stale period.
    fn cancel_llgr_timers(&mut self) {
        self.llgr_family_timers.clear();
    }

    /// Fire the GR restart timer immediately, triggering stale route purge.
    /// Used when an API call forces the peer down while in GR helper mode.
    fn fire_gr_timer(&mut self) {
        if let Some(tx) = self.gr_restart_timer.take() {
            let _ = tx.send(());
        }
    }

    /// Fire all per-family LLGR timers immediately, triggering stale route deletion.
    /// Used when a peer is forced down while in the LLGR stale period.
    fn fire_llgr_timers(&mut self) {
        for (_, tx) in self.llgr_family_timers.drain() {
            let _ = tx.send(());
        }
    }

    /// Tear down the peer: fire GR/LLGR timers, optionally stop the active-connect loop,
    /// and send a close reason to any live session tasks.
    fn force_down(&mut self, reason: CloseReason, cancel_active_connect: bool) {
        self.fire_gr_timer();
        self.fire_llgr_timers();
        if cancel_active_connect {
            self.active_connect_cancel_tx.take();
            self.active_connect_join_handle.take();
        }
        let mut arb = self.conn_arbiter.lock().unwrap();
        for tx in [arb.active_close_tx.take(), arb.passive_close_tx.take()]
            .into_iter()
            .flatten()
        {
            let _ = tx.send(reason.clone());
        }
    }
}

/// Administrative peer record stored in `Global::peers` under the global
/// `RwLock`.
///
/// Lifetime: from `add_peer` (config or gRPC) until the peer is deleted.
/// Not tied to any specific BGP session; a single `Peer` lives across
/// multiple connect/disconnect cycles.
///
/// Contains only the gRPC-visible snapshot (config, atomic state, message
/// counters) plus a handle to `PeerContext` for cross-session mutable state.
/// The split keeps the global lock section lean: gRPC reads never need to
/// acquire the per-peer `PeerContext` mutex.
pub(crate) struct Peer {
    config: PeerConfig,
    admin_down: bool,

    /// Shared with the active `PeerSession`; updated atomically during a session.
    state: Arc<PeerState>,

    counter_tx: Arc<MessageCounter>,
    counter_rx: Arc<MessageCounter>,

    /// Cross-session mutable state (FSM, GR, timers, export map).
    context: Arc<std::sync::Mutex<PeerContext>>,
}

/// Ephemeral snapshot of a `Peer` for a single gRPC list/get response.
///
/// Lifetime: one gRPC handler invocation.  Cheap to construct: config is
/// cloned once, state and counters are `Arc` references into the live peer.
pub(super) struct PeerView {
    config: PeerConfig,
    admin_down: bool,
    state: Arc<PeerState>,
    counter_tx: Arc<MessageCounter>,
    counter_rx: Arc<MessageCounter>,
    route_stats: FnvHashMap<Family, table::PrefixStats>,
    /// True if the remote peer is currently restarting (we are acting as helper).
    gr_peer_restarting: bool,
    /// True if this router is the restarting speaker for this peer.
    gr_local_restarting: bool,
}

impl PeerView {
    fn update_stats(&mut self, rti: FnvHashMap<Family, table::PrefixStats>) {
        for (f, v) in rti {
            let stats = self.route_stats.entry(f).or_default();
            stats.received += v.received;
            stats.accepted += v.accepted;
        }
    }
}

impl Peer {
    /// Returns `(remote_addr, PerPeerHeader, PeerUp message)` if this peer is
    /// currently Established, or `None` otherwise.  Used by BMP to build the
    /// initial PeerUp burst without exposing private `Peer` fields.
    pub(crate) fn bmp_peer_up(
        &self,
        local_router_id: Ipv4Addr,
    ) -> Option<(IpAddr, bmp::PerPeerHeader, bmp::Message)> {
        let addrs_guard = self.state.session_addrs.load();
        let addrs = (*addrs_guard).as_ref()?;
        let remote_asn = self.state.remote_asn.load(Ordering::Relaxed);
        let remote_id = Ipv4Addr::from(self.state.remote_id.load(Ordering::Relaxed));
        let peer_header = bmp::PerPeerHeader::new(
            0,
            remote_asn,
            remote_id,
            0,
            self.config.remote_addr,
            self.state.peer_up_at.load(Ordering::Relaxed) as u32,
        );
        let msg = bmp::Message::PeerUp {
            header: peer_header.clone(),
            local_addr: addrs.local.ip(),
            local_port: addrs.local.port(),
            remote_port: addrs.remote_port,
            remote_open: bgp::Message::Open(bgp::Open {
                as_number: remote_asn,
                holdtime: HoldTime::new(self.state.remote_holdtime.load(Ordering::Relaxed))
                    .unwrap_or(HoldTime::DISABLED),
                router_id: u32::from(remote_id),
                capability: self
                    .state
                    .remote_cap
                    .load()
                    .as_deref()
                    .cloned()
                    .unwrap_or_default(),
            }),
            local_open: bgp::Message::Open(bgp::Open {
                as_number: self.config.local_asn,
                holdtime: HoldTime::new(self.config.holdtime as u16).unwrap_or(HoldTime::DISABLED),
                router_id: u32::from(local_router_id),
                capability: self.config.local_cap.to_owned(),
            }),
        };
        Some((self.config.remote_addr, peer_header, msg))
    }

    fn view(&self, is_restarting: bool) -> PeerView {
        let ctx = self.context.lock().unwrap();
        PeerView {
            config: self.config.clone(),
            admin_down: self.admin_down,
            state: Arc::clone(&self.state),
            counter_tx: Arc::clone(&self.counter_tx),
            counter_rx: Arc::clone(&self.counter_rx),
            route_stats: FnvHashMap::default(),
            gr_peer_restarting: ctx.gr_state.is_peer_restarting(),
            gr_local_restarting: is_restarting,
        }
    }

    /// True if this peer's export policy override currently references `name`.
    /// Used by `Global::delete_policy` to refuse deleting a policy still in use.
    fn references_policy(&self, name: &str) -> bool {
        self.state
            .export_policy
            .load_full()
            .is_some_and(|a| a.policies.iter().any(|p| p.name.as_ref() == name))
    }

    /// Clears session-negotiated state and connection handles so the peer is
    /// ready for the next connection attempt.  Config fields and
    /// `PeerContext::gr_state` are intentionally left untouched: config is
    /// operator-owned, and gr_state must survive across session boundaries
    /// while GR is active.
    fn clear_session_state(&mut self) {
        self.state.peer_down_at.store(
            SystemTime::now()
                .duration_since(SystemTime::UNIX_EPOCH)
                .unwrap()
                .as_secs(),
            Ordering::Relaxed,
        );
        self.state.remote_asn.store(0, Ordering::Relaxed);
        self.state.remote_cap.store(None);
        self.state.remote_id.store(0, Ordering::Relaxed);
        self.state.remote_holdtime.store(0, Ordering::Relaxed);

        self.state
            .fsm
            .store(SessionState::Idle as u8, Ordering::Relaxed);
        self.state.session_addrs.store(None);
        let mut ctx = self.context.lock().unwrap();
        ctx.active_connect_cancel_tx = None;
        ctx.active_connect_join_handle = None;
        {
            let mut arb = ctx.conn_arbiter.lock().unwrap();
            arb.active_close_tx = None;
            arb.passive_close_tx = None;
        }
    }

    fn peer_role(&self, global: &Global) -> PeerRole {
        let confederation = global.confederation.as_ref().map(|c| (c.id, &c.members));
        if self.config.route_server_client {
            PeerRole::RsClient
        } else if self.config.local_asn != 0
            && self.config.expected_remote_asn == self.config.local_asn
        {
            if self.config.route_reflector.route_reflector_client {
                PeerRole::IbgpRrClient
            } else {
                PeerRole::Ibgp
            }
        } else if confederation
            .as_ref()
            .is_some_and(|(_, members)| members.contains(&self.config.expected_remote_asn))
        {
            PeerRole::ConfedEbgp
        } else {
            PeerRole::Ebgp
        }
    }

    /// Build a `PeerExportContext` for adj-out display (no live session needed).
    ///
    /// Uses the router-id as `local_addr` fallback; `pre_policy_defaults` is
    /// not called for display so the exact local address does not matter.
    fn adj_out_export_ctx(&self, global: &Global) -> PeerExportContext {
        PeerExportContext {
            role: self.peer_role(global),
            local_asn: self.config.local_asn,
            local_addr: IpAddr::V4(self.config.local_router_id),
            link_addr: None,
            confederation_id: global.confederation.as_ref().map_or(0, |c| c.id),
        }
    }

    /// Return the cluster-id used for RR reflection, if applicable.
    fn adj_out_cluster_id(&self, global: &Global) -> Option<Ipv4Addr> {
        match self.peer_role(global) {
            PeerRole::Ibgp | PeerRole::IbgpRrClient => Some(
                self.config
                    .route_reflector
                    .route_reflector_cluster_id
                    .unwrap_or(self.config.local_router_id),
            ),
            _ => None,
        }
    }

    /// Effective send-max for `family` for adj-out display.
    ///
    /// Returns None if no session is currently Established (adj-out should
    /// show empty in that case).  Returns Some(n) when Established: n > 1
    /// if Add-Path TX was negotiated, 1 otherwise.
    fn adj_out_effective_max(&self, family: Family) -> Option<usize> {
        use crate::fsm::{Role, State};
        let ctx = self.context.lock().unwrap();
        let arb = ctx.conn_arbiter.lock().unwrap();
        // Confirm a session is Established; if not, return None.
        [Role::Active, Role::Passive]
            .into_iter()
            .find(|&r| arb.state(r) == State::Established)?;
        let fsm = arb.fsm();
        let send_max = fsm.configured_send_max();
        // Fast path: no Add-Path configured, result is always 1.
        if send_max.is_empty() {
            return Some(1);
        }
        let remote_cap_arc = self.state.remote_cap.load();
        // remote_cap may be None if apply_outputs() has not run yet (e.g. in
        // tests that drive the FSM directly).  Treat that as no Add-Path.
        let remote_cap_opt = remote_cap_arc;
        let remote_cap: &[packet::Capability] = remote_cap_opt
            .as_deref()
            .map(|v| v.as_slice())
            .unwrap_or(&[]);
        let local_cap = fsm.local_cap();
        let result = send_max
            .iter()
            .filter(|(fam, _)| {
                let local_tx = local_cap.iter().any(|c| {
                    if let packet::Capability::AddPath(entries) = c {
                        entries.iter().any(|(f, m)| f == *fam && m & 0x2 != 0)
                    } else {
                        false
                    }
                });
                let remote_rx = remote_cap.iter().any(|c| {
                    if let packet::Capability::AddPath(entries) = c {
                        entries.iter().any(|(f, m)| f == *fam && m & 0x1 != 0)
                    } else {
                        false
                    }
                });
                local_tx && remote_rx
            })
            .find(|(fam, _)| **fam == family)
            .map(|(_, v)| *v)
            .unwrap_or(1);
        Some(result)
    }
}

pub(crate) enum ToPeerEvent {
    NlriChange(Arc<table::NlriChange>),
    /// Trigger a soft reset OUT: re-advertise all current best paths.
    SoftResetOut,
    /// Re-advertise all current best paths for the specified families.
    /// Used by RTC to export VPN routes after the EOR marker (or timer) arrives.
    RouteRefreshFamilies(Vec<Family>),
}

/// TTL for outgoing packets of a BGP session, or None to keep the socket
/// default. With GTSM (RFC 5082) the TTL is 255. Without GTSM, eBGP uses
/// the multihop TTL or 1. Same-AS internal peers keep the socket default
/// (RFC 4271, Section 1.1) so that iBGP can go through other routers.
fn outgoing_ttl(config: &PeerConfig) -> Option<u8> {
    if config.ttl_security.is_some() {
        Some(255)
    } else if config.expected_remote_asn != config.local_asn {
        Some(config.multihop_ttl.unwrap_or(1))
    } else {
        None
    }
}

pub(super) fn enable_active_connect(peer: &mut Peer, ch: mpsc::UnboundedSender<TcpStream>) {
    if peer.admin_down || peer.config.passive || peer.config.delete_on_disconnected {
        return;
    }
    let peer_addr = peer.config.remote_addr;
    // For link-local peers (unnumbered BGP), the socket must carry the
    // interface index as the IPv6 scope ID so the kernel knows which
    // interface to use for the link-local destination.
    let sockaddr: SocketAddr = match (peer_addr, peer.config.neighbor_interface.as_deref()) {
        (IpAddr::V6(v6), Some(ifname)) => {
            let scope_id = nix::net::if_::if_nametoindex(ifname).unwrap_or(0);
            SocketAddr::V6(SocketAddrV6::new(v6, peer.config.remote_port, 0, scope_id))
        }
        _ => SocketAddr::new(peer_addr, peer.config.remote_port),
    };
    let retry_time = peer.config.connect_retry_time;
    let password = peer.config.password.as_ref().map(|x| x.to_string());
    let bind_interface = peer.config.bind_interface.clone();
    let local_address = peer.config.local_address.clone();
    let peer_ifindex = bind_interface.as_deref().map(auth::ifindex_of).unwrap_or(0);
    let ttl = outgoing_ttl(&peer.config);
    let (cancel_tx, mut cancel_rx) = tokio::sync::oneshot::channel::<()>();
    let join_handle = tokio::spawn(async move {
        loop {
            let socket = (|| {
                let socket = match peer_addr {
                    IpAddr::V4(_) => tokio::net::TcpSocket::new_v4()?,
                    IpAddr::V6(_) => tokio::net::TcpSocket::new_v6()?,
                };
                if let Some(dev) = bind_interface.as_deref() {
                    socket.bind_device(Some(dev.as_bytes()))?;
                }
                if let Some(value) = local_address.as_deref() {
                    let mut local = peer::local_socket_address(value)?;
                    // Go's TCP dialer treats either unspecified address as a
                    // wildcard, even when it differs from the remote family.
                    if local.ip().is_unspecified() {
                        local = SocketAddr::new(
                            if peer_addr.is_ipv4() {
                                IpAddr::V4(Ipv4Addr::UNSPECIFIED)
                            } else {
                                IpAddr::V6(Ipv6Addr::UNSPECIFIED)
                            },
                            0,
                        );
                    }
                    socket.bind(local)?;
                }
                if let Some(key) = password.as_ref() {
                    auth::set_md5sig(socket.as_raw_fd(), &peer_addr, key, peer_ifindex);
                }
                // Set the TTL before connect() so that the SYN also uses it.
                // A GTSM peer can check the TTL of the SYN too.
                if let Some(ttl) = ttl {
                    let _ = auth::set_ttl(&socket, &peer_addr, ttl);
                }
                Ok::<_, std::io::Error>(socket)
            })();
            match socket {
                Ok(socket) => tokio::select! {
                    result = tokio::time::timeout(
                        tokio::time::Duration::from_secs(5),
                        socket.connect(sockaddr),
                    ) => {
                        match result {
                            Ok(Ok(stream)) => {
                                let _ = ch.send(stream);
                                return;
                            }
                            Ok(Err(e)) => log::debug!("connect to {peer_addr} failed: {e}"),
                            Err(_) => log::debug!("connect to {peer_addr} timed out"),
                        }
                    }
                    _ = &mut cancel_rx => return,
                },
                Err(e) => log::warn!("socket setup for peer {peer_addr} failed: {e}"),
            }
            tokio::select! {
                _ = tokio::time::sleep(tokio::time::Duration::from_secs(retry_time)) => {}
                _ = &mut cancel_rx => return,
            }
        }
    });
    let mut ctx = peer.context.lock().unwrap();
    ctx.active_connect_cancel_tx = Some(cancel_tx);
    ctx.active_connect_join_handle = Some(join_handle);
}

fn create_listen_socket(
    addr: SocketAddr,
    device: Option<&str>,
) -> std::io::Result<std::net::TcpListener> {
    let sock = socket2::Socket::new(
        match addr {
            SocketAddr::V4(_) => socket2::Domain::IPV4,
            SocketAddr::V6(_) => socket2::Domain::IPV6,
        },
        socket2::Type::STREAM,
        None,
    )?;
    if addr.is_ipv6() {
        sock.set_only_v6(true)?;
    }

    sock.set_reuse_address(true)?;
    sock.set_reuse_port(true)?;
    sock.set_nonblocking(true)?;
    if let Some(dev) = device {
        sock.bind_device(Some(dev.as_bytes()))?;
    }
    sock.bind(&addr.into())?;
    sock.listen(4096)?;

    Ok(sock.into())
}

/// Addresses to listen on. An empty list means the default wildcard
/// addresses (0.0.0.0 and ::), same as GoBGP.
fn listen_addrs(addrs: &[IpAddr], port: u16) -> (Vec<SocketAddr>, bool) {
    if addrs.is_empty() {
        (
            vec![
                SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), port),
                SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), port),
            ],
            true,
        )
    } else {
        (
            addrs.iter().map(|a| SocketAddr::new(*a, port)).collect(),
            false,
        )
    }
}

/// A bind error that does not stop the start. Only the default wildcard
/// IPv6 address on a host without IPv6 support is skipped.
fn is_ignorable_listen_error(addr: &SocketAddr, is_default: bool, e: &std::io::Error) -> bool {
    is_default && addr.is_ipv6() && e.raw_os_error() == Some(libc::EAFNOSUPPORT)
}

/// Create all BGP listen sockets. If one of them fails, the sockets
/// already created are closed and an error is returned.
fn create_listen_sockets(
    addrs: Vec<SocketAddr>,
    is_default: bool,
    device: Option<&str>,
) -> Result<Vec<(std::net::TcpListener, u32)>, String> {
    let ifindex = device.map(auth::ifindex_of).unwrap_or(0);
    let mut listeners = Vec::with_capacity(addrs.len());
    for addr in addrs {
        match create_listen_socket(addr, device) {
            Ok(l) => listeners.push((l, ifindex)),
            Err(e) if is_ignorable_listen_error(&addr, is_default, &e) => {
                log::warn!("skip listening on {addr}: {e}");
            }
            Err(e) => return Err(format!("failed to listen on {addr}: {e}")),
        }
    }
    Ok(listeners)
}

pub(crate) type GlobalHandle = Arc<tokio::sync::RwLock<Global>>;

/// Active BGP confederation configuration (RFC 5065).
///
/// Present only when confederation is enabled.  Set once at StartBgp time;
/// no dynamic changes are supported (same as GoBGP).
pub(super) struct ConfederationConfig {
    /// Externally visible AS number (Confederation Identifier).
    id: u32,
    /// Member-AS numbers.  O(1) lookup for ConfedEbgp peer classification.
    members: FnvHashSet<u32>,
}

pub(crate) struct Global {
    pub(crate) asn: u32,
    pub(crate) router_id: Ipv4Addr,
    listen_port: Option<u16>,
    listen_sockets: Vec<(RawFd, u32)>,
    /// Listen sockets created at start, with their ifindex. The listener
    /// loop takes them when it starts.
    pending_listeners: Vec<(std::net::TcpListener, u32)>,
    pub(crate) peers: FnvHashMap<IpAddr, Peer>,
    /// Effective local RR cluster IDs, shared with existing sessions so peer
    /// configuration changes take effect without locking Global on UPDATEs.
    local_cluster_ids: Arc<ArcSwap<FnvHashSet<Ipv4Addr>>>,
    peer_group: FnvHashMap<String, PeerGroup>,

    confederation: Option<ConfederationConfig>,

    ptable: table::PolicyTable,

    rpki_clients: FnvHashMap<SocketAddr, RpkiClient>,
    bmp_clients: FnvHashMap<SocketAddr, BmpClient>,
    mrt_dumpers: FnvHashMap<String, CancellationToken>,
    watch_event_cancels: FnvHashMap<SubscriptionId, CancellationToken>,

    /// Selection Deferral state machine for the Restarting Speaker (RFC 4724 §4.1).
    /// Present only when the daemon started with --graceful-restart.
    selection_deferral: Option<crate::gr::RestartingDeferral>,
    /// Abort handle for the global Selection_Deferral_Timer (RFC 4724 §4.1).
    selection_deferral_timer: Option<tokio::task::AbortHandle>,

    /// Kernel integration service. Drop aborts the background task.
    kernel_service: Option<kernel::KernelService>,
    /// Sender end of the kernel event channel; cloned into KernelService::start.
    kernel_event_tx: mpsc::UnboundedSender<kernel::KernelEvent>,

    /// BFD server handle.  None until at least one BFD-enabled peer exists.
    pub(crate) bfd_handle: Option<crate::bfd::BfdHandle>,
    /// Sender end of the BFD event channel; shared with bfd_handle.
    bfd_event_tx: mpsc::UnboundedSender<crate::bfd::BfdEvent>,

    /// Sending on this channel causes the BGP listener loop to stop, enabling
    /// a subsequent start_bgp call to restart it.  None when BGP is not running.
    stop_tx: Option<tokio::sync::oneshot::Sender<()>>,
}

impl Global {
    const BGP_PORT: u16 = 179;

    /// Matches GoBGP's `table.GLOBAL_RIB_NAME`: `PolicyAssignment.name` is
    /// treated as the global assignment when it is either empty or this
    /// literal; any other value must parse as a peer address.
    const GLOBAL_RIB_NAME: &'static str = "global";

    fn is_global_rib_name(name: &str) -> bool {
        name.is_empty() || name == Self::GLOBAL_RIB_NAME
    }

    fn new(
        kernel_event_tx: mpsc::UnboundedSender<kernel::KernelEvent>,
        bfd_event_tx: mpsc::UnboundedSender<crate::bfd::BfdEvent>,
    ) -> Global {
        Global {
            asn: 0,
            router_id: Ipv4Addr::new(0, 0, 0, 0),
            listen_port: None,
            listen_sockets: Vec::new(),
            pending_listeners: Vec::new(),
            peers: FnvHashMap::default(),
            local_cluster_ids: Arc::new(ArcSwap::from_pointee(FnvHashSet::default())),
            peer_group: FnvHashMap::default(),

            confederation: None,

            ptable: table::PolicyTable::new(),

            rpki_clients: FnvHashMap::default(),
            bmp_clients: FnvHashMap::default(),
            mrt_dumpers: FnvHashMap::default(),
            watch_event_cancels: FnvHashMap::default(),

            selection_deferral: None,
            selection_deferral_timer: None,

            kernel_service: None,
            kernel_event_tx,

            bfd_handle: None,
            bfd_event_tx,

            stop_tx: None,
        }
    }

    fn apply_global_config(
        &mut self,
        tables: Arc<TableManager>,
        config: &rustybgp_config::BgpConfig,
    ) -> Result<bool, Error> {
        if let Some(global_config) = config.global.as_ref().and_then(|g| g.config.as_ref()) {
            if let Some(asn) = global_config.r#as {
                self.asn = asn;
            }
            if let Some(router_id) = global_config.router_id {
                self.router_id = router_id;
            }
            // When port is absent in the config file, default to BGP_PORT (179).
            // Explicit port: -1 disables listening; port: 0 is rejected because
            // it is ambiguous (the gRPC API uses 0 to mean "default", but the
            // config file should be unambiguous).
            self.listen_port = match global_config.port {
                None => Some(Global::BGP_PORT),
                Some(i32::MIN..=-1) => None,
                Some(0) => {
                    return Err(Error::InvalidArgument(
                        "port 0 is not valid in config; use port: -1 to disable listening"
                            .to_string(),
                    ));
                }
                Some(p @ 1..=65535) => Some(p as u16),
                Some(_) => return Err(Error::InvalidArgument("invalid listen port".to_string())),
            };
        }

        if let Some((id, c)) = config
            .global
            .as_ref()
            .and_then(|x| x.confederation.as_ref())
            .and_then(|x| x.config.as_ref())
            .filter(|c| c.enabled.unwrap_or(false))
            .and_then(|c| c.identifier.filter(|&id| id != 0).map(|id| (id, c)))
        {
            self.confederation = Some(ConfederationConfig {
                id,
                members: c
                    .member_as_list
                    .as_deref()
                    .unwrap_or(&[])
                    .iter()
                    .copied()
                    .collect(),
            });
        }

        let o = config
            .global
            .as_ref()
            .and_then(|g| g.route_selection_options.as_ref())
            .and_then(|o| o.config.as_ref());
        tables.set_selection_options(table::SelectionOptions {
            always_compare_med: o.and_then(|c| c.always_compare_med).unwrap_or(false),
            external_compare_router_id: o
                .and_then(|c| c.external_compare_router_id)
                .unwrap_or(false),
        });

        Ok(self.asn != 0)
    }

    fn add_bmp_client(
        &mut self,
        sockaddr: SocketAddr,
    ) -> Result<(CancellationToken, Arc<crate::bmp::BmpClientState>), ()> {
        use std::collections::hash_map::Entry;
        match self.bmp_clients.entry(sockaddr) {
            Entry::Occupied(_) => Err(()),
            Entry::Vacant(v) => {
                let client = BmpClient::new();
                let cancel = client.cancel.clone();
                let state = Arc::clone(&client.state);
                v.insert(client);
                Ok((cancel, state))
            }
        }
    }

    fn remove_bmp_client(&mut self, sockaddr: SocketAddr) -> bool {
        if let Some(client) = self.bmp_clients.remove(&sockaddr) {
            client.cancel.cancel();
            true
        } else {
            false
        }
    }

    fn iter_bmp_clients(&self) -> impl Iterator<Item = (&SocketAddr, &BmpClient)> {
        self.bmp_clients.iter()
    }

    fn add_rpki_client(
        &mut self,
        sockaddr: SocketAddr,
    ) -> Result<(CancellationToken, Arc<Notify>, Arc<RpkiState>), ()> {
        use std::collections::hash_map::Entry;
        match self.rpki_clients.entry(sockaddr) {
            Entry::Occupied(_) => Err(()),
            Entry::Vacant(v) => {
                let client = RpkiClient::new();
                let cancel = client.cancel.clone();
                let soft_reset = Arc::clone(&client.soft_reset);
                let state = Arc::clone(&client.state);
                v.insert(client);
                Ok((cancel, soft_reset, state))
            }
        }
    }

    fn remove_rpki_client(&mut self, sockaddr: SocketAddr) -> bool {
        if let Some(client) = self.rpki_clients.remove(&sockaddr) {
            client.cancel.cancel();
            true
        } else {
            false
        }
    }

    fn iter_rpki_clients(&self) -> impl Iterator<Item = (&SocketAddr, &RpkiClient)> {
        self.rpki_clients.iter()
    }

    /// RFC 4456 §§7–8: only a route reflector has a local cluster ID.
    /// Check all local clusters on receipt, including from non-client peers.
    fn rebuild_local_cluster_ids(&self) {
        let ids = self
            .peers
            .values()
            .filter(|p| p.peer_role(self) == PeerRole::IbgpRrClient)
            .map(|p| {
                p.config
                    .route_reflector
                    .route_reflector_cluster_id
                    .unwrap_or(p.config.local_router_id)
            })
            .collect();
        self.local_cluster_ids.store(Arc::new(ids));
    }

    /// Replaces the whole policy table and the global import and export
    /// assignments.
    ///
    /// Each per-peer export override is rebuilt against the new table with
    /// the same policy names and default action, as GoBGP's SetPolicies
    /// does. If a name is not in the new table, nothing is replaced and an
    /// error is returned.
    fn replace_policies(
        &mut self,
        tables: &TableManager,
        ptable: table::PolicyTable,
        import: Option<Arc<table::PolicyAssignment>>,
        export: Option<Arc<table::PolicyAssignment>>,
    ) -> Result<(), Error> {
        let mut rebuilt = Vec::new();
        for peer in self.peers.values() {
            if let Some(old) = peer.state.export_policy.load_full() {
                let names = old.policies.iter().map(|p| p.name.to_string()).collect();
                let new = ptable.build_assignment(
                    None,
                    &old.name,
                    table::PolicyDirection::Export,
                    old.disposition,
                    names,
                )?;
                rebuilt.push((peer, new));
            }
        }
        for (peer, new) in rebuilt {
            peer.state.export_policy.store(Some(new));
        }
        self.ptable = ptable;
        tables.import_policy.store(import);
        tables.export_policy.store(export);
        Ok(())
    }

    fn add_peer_group(&mut self, name: String, pg: PeerGroup) -> Result<(), Error> {
        match self.peer_group.entry(name) {
            Occupied(_) => Err(Error::AlreadyExists(
                "peer group name already exists".to_string(),
            )),
            Vacant(v) => {
                v.insert(pg);
                Ok(())
            }
        }
    }

    fn add_dynamic_neighbor(
        &mut self,
        peer_group: &str,
        prefix: packet::IpNet,
    ) -> Result<(), Error> {
        let pg = self
            .peer_group
            .get_mut(peer_group)
            .ok_or_else(|| Error::NotFound("peer group isn't found".to_string()))?;
        if pg.dynamic_peers.iter().any(|p| p.prefix == prefix) {
            return Err(Error::AlreadyExists("prefix already exists".to_string()));
        }
        pg.dynamic_peers.push(DynamicPeer { prefix });
        Ok(())
    }

    fn delete_peer_group(&mut self, name: &str) -> Result<(), Error> {
        match self.peer_group.get(name) {
            None => Err(Error::NotFound("peer group not found".to_string())),
            Some(pg) if !pg.dynamic_peers.is_empty() => Err(Error::FailedPrecondition(
                "peer group has dynamic neighbors; delete them first".to_string(),
            )),
            Some(_) => {
                self.peer_group.remove(name);
                Ok(())
            }
        }
    }

    /// Removes `prefix` from the dynamic neighbors of `peer_group`. Dynamic
    /// peers that are already up are not affected.
    fn delete_dynamic_neighbor(
        &mut self,
        peer_group: &str,
        prefix: packet::IpNet,
    ) -> Result<(), Error> {
        let pg = self
            .peer_group
            .get_mut(peer_group)
            .ok_or_else(|| Error::NotFound("peer group not found".to_string()))?;
        let before = pg.dynamic_peers.len();
        pg.dynamic_peers.retain(|dp| dp.prefix != prefix);
        if pg.dynamic_peers.len() == before {
            return Err(Error::NotFound(
                "prefix not found in peer group".to_string(),
            ));
        }
        Ok(())
    }

    /// Removes a peer and closes its session with a Cease NOTIFICATION
    /// (Peer De-configured).
    fn delete_peer(&mut self, addr: IpAddr) -> Result<(), Error> {
        let p = self
            .peers
            .remove(&addr)
            .ok_or_else(|| Error::NotFound("peer not found".to_string()))?;
        self.rebuild_local_cluster_ids();
        {
            let mut ctx = p.context.lock().unwrap();
            ctx.force_down(
                CloseReason::SendMessage(bgp::Message::Notification(
                    rustybgp_packet::Notification::CeasePeerDeconfigured,
                )),
                true,
            );
        }
        if p.config.password.is_some() {
            for &(fd, ifindex) in &self.listen_sockets {
                auth::set_md5sig(fd, &addr, "", ifindex);
            }
        }
        if let Some(bfd) = &self.bfd_handle {
            bfd.remove_peer(addr);
        }
        Ok(())
    }

    /// Adds a statically configured peer, from the config file or from the
    /// AddPeer API. Applies the named peer group, if it exists, and installs
    /// the peer's TCP MD5 key on the listen sockets. Dynamic peers are created
    /// by `add_peer()` directly and do not go through this function.
    fn add_static_peer(
        &mut self,
        mut params: PeerParams,
        peer_group: Option<&str>,
        tx: Option<mpsc::UnboundedSender<TcpStream>>,
    ) -> std::result::Result<(), Error> {
        if let Some(pg) = peer_group
            .filter(|n| !n.is_empty())
            .and_then(|n| self.peer_group.get(n))
        {
            params.apply_peer_group(pg);
        }
        let addr = params.remote_addr;
        self.add_peer(params, tx)?;
        if let Some(password) = self
            .peers
            .get(&addr)
            .and_then(|p| p.config.password.as_ref())
        {
            for &(fd, ifindex) in &self.listen_sockets {
                auth::set_md5sig(fd, &addr, password, ifindex);
            }
        }
        Ok(())
    }

    fn add_peer(
        &mut self,
        mut params: PeerParams,
        tx: Option<mpsc::UnboundedSender<TcpStream>>,
    ) -> std::result::Result<(), Error> {
        peer::validate_local_address(params.local_address.as_deref(), params.remote_addr)
            .map_err(Error::InvalidArgument)?;
        if self.peers.contains_key(&params.remote_addr) {
            return Err(Error::AlreadyExists(
                "peer address already exists".to_string(),
            ));
        }
        // RFC 5065 §4: external peers see the confederation identifier as the
        // local AS number in OPEN messages, not the member-AS number.
        if let Some(conf) = &self.confederation
            && !conf.members.contains(&params.expected_remote_asn)
        {
            params.local_asn = conf.id;
        }
        // Extract bfd_config and export_policy before params.build() consumes params.
        let bfd_config = params.bfd_config.take();
        let export_policy = params
            .export_policy
            .take()
            .map(|(disposition, names)| {
                self.ptable.build_assignment(
                    None,
                    &params.remote_addr.to_string(),
                    table::PolicyDirection::Export,
                    disposition,
                    names,
                )
            })
            .transpose()?;
        let mut peer = params.build(u32::from(self.router_id), self.asn);
        if peer.admin_down {
            peer.state
                .fsm
                .store(SessionState::Connect as u8, Ordering::Relaxed);
        }
        if let Some(tx) = tx {
            enable_active_connect(&mut peer, tx);
        }
        if let Some(export_policy) = export_policy {
            peer.state.export_policy.store(Some(export_policy));
        }
        let addr = peer.config.remote_addr;
        self.peers.insert(addr, peer);
        self.rebuild_local_cluster_ids();

        // Register with BFD server if the peer has BFD enabled.
        if let Some(bfd_cfg) = bfd_config {
            let handle = self
                .bfd_handle
                .get_or_insert_with(|| crate::bfd::BfdHandle::start(self.bfd_event_tx.clone()));
            handle.add_peer(addr, bfd_cfg);
        }

        Ok(())
    }

    /// Deletes (`all=true`) or partially edits (`all=false`, removing the given
    /// statement names) a named policy. Refuses (`TableError::StillInUse`) if any
    /// assignment -- global (import or export) or any peer's per-peer export
    /// override -- still references it; see [[per-peer-policy]] design (a) and
    /// GoBGP's `DeletePolicy`/`inUse()` (which this mirrors, but checks both
    /// directions correctly rather than checking EXPORT twice, and -- unlike
    /// GoBGP -- also rejects the `all=false` partial edit when in use; see
    /// `delete_defined_set` in `table/src/policy.rs` for why).
    pub(super) fn delete_policy(
        &mut self,
        tables: Arc<TableManager>,
        name: &str,
        preserve_statements: bool,
        all: bool,
        statement_names: Vec<String>,
    ) -> Result<(), Error> {
        if self.peers.values().any(|p| p.references_policy(name)) {
            return Err(Error::Table(table::TableError::StillInUse(
                name.to_string(),
            )));
        }
        let (import, export) =
            self.ptable
                .delete_policy(name, preserve_statements, all, statement_names)?;
        tables.import_policy.store(import);
        tables.export_policy.store(export);
        Ok(())
    }

    /// Creates `name`, or (GoBGP `Policy.Add` semantics) appends `statement_names`
    /// to it if it already exists. Refuses to merge into an in-use policy for the
    /// same reason `delete_policy`'s `all=false` partial edit does; success
    /// therefore never touches an active assignment, so unlike `delete_policy`
    /// there is nothing to re-store into `TableManager`.
    pub(super) fn add_policy(
        &mut self,
        name: &str,
        statement_names: Vec<String>,
    ) -> Result<(), Error> {
        if self.peers.values().any(|p| p.references_policy(name)) {
            return Err(Error::Table(table::TableError::StillInUse(
                name.to_string(),
            )));
        }
        self.ptable.add_policy(name, statement_names)?;
        Ok(())
    }

    /// `req.name`: empty or `"global"` means the global assignment (see
    /// `is_global_rib_name`); otherwise it must parse as a peer address
    /// (IPv4/IPv6, matching GoBGP's convention), and the assignment applies
    /// only to that peer's export policy (per-peer import is not supported).
    pub(super) fn add_policy_assignment(
        &mut self,
        tables: Arc<TableManager>,
        req: api::PolicyAssignment,
    ) -> Result<(), Error> {
        let (name, direction, default_action, policy_names) =
            convert::policy_assignment_from_api(req)?;
        if Self::is_global_rib_name(&name) {
            let (dir, assignment) =
                self.ptable
                    .add_assignment(&name, direction, default_action, policy_names)?;
            if dir == table::PolicyDirection::Import {
                tables.import_policy.store(Some(Arc::clone(&assignment)));
            } else {
                tables.export_policy.store(Some(Arc::clone(&assignment)));
            }
            return Ok(());
        }
        if direction != table::PolicyDirection::Export {
            return Err(Error::InvalidArgument(
                "per-peer import policy is not supported".to_string(),
            ));
        }
        let addr: IpAddr = name
            .parse()
            .map_err(|_| Error::InvalidArgument(format!("{name} is not a valid peer address")))?;
        let peer = self
            .peers
            .get(&addr)
            .ok_or_else(|| Error::InvalidArgument(format!("peer {addr} isn't found")))?;
        let existing = peer.state.export_policy.load_full();
        let assignment = self.ptable.build_assignment(
            existing.as_deref(),
            &name,
            table::PolicyDirection::Export,
            default_action,
            policy_names,
        )?;
        peer.state.export_policy.store(Some(assignment));
        Ok(())
    }

    /// See `add_policy_assignment` for the `name` convention.
    pub(super) fn delete_policy_assignment(
        &mut self,
        tables: Arc<TableManager>,
        name: String,
        direction: table::PolicyDirection,
        policy_names: Vec<String>,
        all: bool,
    ) -> Result<(), Error> {
        if Self::is_global_rib_name(&name) {
            let updated = self
                .ptable
                .delete_policy_assignment(direction, &policy_names, all)?;
            if direction == table::PolicyDirection::Import {
                tables.import_policy.store(updated);
            } else {
                tables.export_policy.store(updated);
            }
            return Ok(());
        }
        if direction != table::PolicyDirection::Export {
            return Err(Error::InvalidArgument(
                "per-peer import policy is not supported".to_string(),
            ));
        }
        let addr: IpAddr = name
            .parse()
            .map_err(|_| Error::InvalidArgument(format!("{name} is not a valid peer address")))?;
        let peer = self
            .peers
            .get(&addr)
            .ok_or_else(|| Error::InvalidArgument(format!("peer {addr} isn't found")))?;
        if all {
            peer.state.export_policy.store(None);
            return Ok(());
        }
        let existing = peer.state.export_policy.load_full();
        let old = existing.as_deref().ok_or(table::TableError::NotFound)?;
        peer.state
            .export_policy
            .store(Some(old.without_policies(&policy_names)));
        Ok(())
    }

    async fn serve(
        bgp: Option<config::BgpConfig>,
        bgp_path: Option<std::path::PathBuf>,
        any_peer: bool,
        is_restarting: bool,
        active_tx: mpsc::UnboundedSender<TcpStream>,
        mut active_rx: mpsc::UnboundedReceiver<TcpStream>,
        api_sockaddr: SocketAddr,
    ) {
        let (kernel_event_tx, mut kernel_event_rx) =
            mpsc::unbounded_channel::<kernel::KernelEvent>();
        let (bfd_event_tx, mut bfd_event_rx) = mpsc::unbounded_channel::<crate::bfd::BfdEvent>();
        let global: GlobalHandle = Arc::new(tokio::sync::RwLock::new(Global::new(
            kernel_event_tx,
            bfd_event_tx,
        )));
        let tables: TableHandle = Arc::new(TableManager::new(
            num_cpus::get().min(table::MAX_NUM_SHARDS),
        ));

        let notify = Arc::new(tokio::sync::Notify::new());

        if let Some(bgp) = bgp.as_ref() {
            let mut server = global.write().await;
            match server.apply_global_config(tables.clone(), bgp) {
                Ok(ready) => {
                    if ready {
                        if let Some(listen_port) = server.listen_port {
                            let global_config = bgp.global.as_ref().and_then(|g| g.config.as_ref());
                            let (addrs, is_default) = listen_addrs(
                                global_config
                                    .and_then(|c| c.local_address_list.as_deref())
                                    .unwrap_or(&[]),
                                listen_port,
                            );
                            let device = global_config
                                .and_then(|c| c.bind_to_device.as_deref())
                                .filter(|s| !s.is_empty());
                            match create_listen_sockets(addrs, is_default, device) {
                                Ok(listeners) => server.pending_listeners = listeners,
                                Err(e) => {
                                    log::error!("{e}");
                                    std::process::exit(1);
                                }
                            }
                        }
                        notify.notify_one();
                    }
                }
                Err(e) => panic!("{:?}", e),
            }
        }

        if let Some(mrt) = bgp.as_ref().and_then(|x| x.mrt_dump.as_ref()) {
            for m in mrt {
                if let Some(config) = m.config.as_ref()
                    && let Some(dump_type) = config.dump_type.as_ref()
                {
                    let is_table_dump = match dump_type {
                        config::generate::MrtType::Updates => false,
                        config::generate::MrtType::Table => true,
                    };
                    if let Some(filename) = config.file_name.as_ref() {
                        let cancel = CancellationToken::new();
                        {
                            let mut g = global.write().await;
                            if g.mrt_dumpers.contains_key(filename) {
                                log::warn!("mrt dumper already enabled for {filename}, skipping");
                                continue;
                            }
                            g.mrt_dumpers.insert(filename.clone(), cancel.clone());
                        }
                        let interval = config.rotation_interval.as_ref().map_or(0, |x| *x);
                        let filename = filename.clone();
                        let mut d = crate::mrt::MrtDumper::new(&filename, interval);
                        match tokio::fs::File::create(std::path::Path::new(&d.pathname())).await {
                            Ok(file) => {
                                let tables2 = tables.clone();
                                if is_table_dump {
                                    let router_id = global.read().await.router_id;
                                    tokio::spawn(async move {
                                        if let Err(e) =
                                            d.serve_table(file, cancel, tables2, router_id).await
                                        {
                                            log::error!("mrt table dumper failed: {:?}", e);
                                        }
                                    });
                                } else {
                                    tokio::spawn(async move {
                                        if let Err(e) = d.serve(file, cancel, tables2).await {
                                            log::error!("mrt dumper failed: {:?}", e);
                                        }
                                    });
                                }
                            }
                            Err(e) => {
                                global.write().await.mrt_dumpers.remove(&filename);
                                log::error!("failed to create mrt dump file: {:?}", e);
                            }
                        }
                    } else {
                        log::warn!("mrt dump filename needs to be specified");
                    }
                }
            }
        }
        if let Some(zebra_cfg) = bgp
            .as_ref()
            .and_then(|x| x.zebra.as_ref())
            .and_then(|x| x.config.as_ref())
            .filter(|x| x.enabled == Some(true))
        {
            let redistribute: Vec<kernel::Protocol> = zebra_cfg
                .redistribute_route_type_list
                .iter()
                .flatten()
                .filter_map(|s| kernel::route_type_to_protocol(s))
                .collect();
            let event_tx = global.read().await.kernel_event_tx.clone();
            match kernel::KernelService::start(redistribute, event_tx) {
                Ok((service, handle)) => {
                    global.write().await.kernel_service = Some(service);
                    tables.kernel_handle.store(Some(Arc::new(handle)));
                    log::info!("kernel route integration enabled");
                }
                Err(e) => {
                    log::error!("failed to enable kernel route integration: {:?}", e);
                }
            }
        }
        if let Some(bmp_servers) = bgp.as_ref().and_then(|x| x.bmp_servers.as_ref()) {
            let mut server = global.write().await;
            for s in bmp_servers {
                let config = s.config.as_ref().unwrap();
                let sockaddr =
                    SocketAddr::new(config.address.unwrap(), config.port.unwrap() as u16);
                match server.add_bmp_client(sockaddr) {
                    Err(()) => panic!("duplicated bmp server {}", sockaddr),
                    Ok((cancel, state)) => {
                        BmpClient::try_connect(
                            sockaddr,
                            cancel,
                            state,
                            global.clone(),
                            tables.clone(),
                            crate::bmp::BmpPolicy::Pre,
                        );
                    }
                }
            }
        }
        if let Some(bgp) = bgp.as_ref()
            && let Err(e) =
                config_file::apply_peer_policy_config(&global, &tables, &active_tx, bgp).await
        {
            panic!("{:?}", e);
        }
        if let Some(rpki_servers) = bgp.as_ref().and_then(|x| x.rpki_servers.as_ref()) {
            for s in rpki_servers {
                let addr = s.config.as_ref().and_then(|c| c.address);
                let port = s
                    .config
                    .as_ref()
                    .and_then(|c| c.port)
                    .map(|p| p as u16)
                    .unwrap_or(323);
                if let Some(addr) = addr {
                    let sockaddr = SocketAddr::new(addr, port);
                    match global.write().await.add_rpki_client(sockaddr) {
                        Err(()) => {
                            log::warn!("rpki client {} already exists", sockaddr);
                        }
                        Ok((cancel, soft_reset, state)) => {
                            crate::rpki::RpkiClient::try_connect(
                                sockaddr,
                                cancel,
                                soft_reset,
                                state,
                                tables.clone(),
                            );
                        }
                    }
                }
            }
        }
        // Initialize Restarting Speaker deferral when started with --graceful-restart
        // and a config file (file-based startup only).
        if is_restarting && bgp.is_some() {
            let gr_peers: fnv::FnvHashMap<IpAddr, Vec<Family>> = {
                let server = global.read().await;
                server
                    .peers
                    .iter()
                    .filter_map(|(addr, peer)| {
                        peer.config
                            .graceful_restart
                            .as_ref()
                            .map(|gr| (*addr, gr.families.clone()))
                    })
                    .collect()
            };
            // Read Selection_Deferral_Timer from Global GR config (stale_routes_time).
            // None → default 360 s; 0 → disabled (wait indefinitely); >0 → use that value.
            let selection_deferral_time: Option<std::time::Duration> = bgp
                .as_ref()
                .and_then(|b| b.global.as_ref())
                .and_then(|g| g.graceful_restart.as_ref())
                .and_then(|gr| gr.config.as_ref())
                .and_then(|c| c.stale_routes_time)
                .map_or(Some(std::time::Duration::from_secs(360)), |secs| {
                    if secs == 0.0 {
                        None
                    } else {
                        Some(std::time::Duration::from_secs_f64(secs))
                    }
                });
            let (deferral, init_outputs) =
                crate::gr::RestartingDeferral::new(gr_peers, selection_deferral_time);
            if !deferral.is_completed() {
                for output in &init_outputs {
                    if let crate::gr::RestartingOutput::DeferFamilies(families) = output {
                        tables.start_deferral_families(families);
                    }
                }
                global.write().await.selection_deferral = Some(deferral);
            }
        }

        if let (Some(bgp), Some(path)) = (bgp, bgp_path) {
            config_file::spawn_reloader(
                global.clone(),
                tables.clone(),
                active_tx.clone(),
                path,
                bgp,
            );
        }

        if any_peer {
            let mut server = global.write().await;
            server.peer_group.insert(
                "any".to_string(),
                PeerGroup {
                    local_address: None,
                    as_number: 0,
                    dynamic_peers: vec![
                        DynamicPeer {
                            prefix: packet::IpNet::from_str("0.0.0.0/0").unwrap(),
                        },
                        DynamicPeer {
                            prefix: packet::IpNet::from_str("::/0").unwrap(),
                        },
                    ],
                    route_server_client: false,
                    holdtime: None,
                    local_asn: 0,
                    passive: false,
                    route_reflector: RouteReflectorConfig::default(),
                    multihop_ttl: None,
                    ttl_security: None,
                    auth_password: None,
                    connect_retry_time: None,
                    families: FnvHashMap::default(),
                    send_max: FnvHashMap::default(),
                    graceful_restart: None,
                    llgr: None,
                },
            );
        }

        start_grpc_server(
            global.clone(),
            tables.clone(),
            notify.clone(),
            active_tx.clone(),
            api_sockaddr,
        );

        loop {
            notify.notified().await;
            let listen_sockets = {
                let mut server = global.write().await;
                let listen_sockets = std::mem::take(&mut server.pending_listeners);
                server.listen_sockets.extend(
                    listen_sockets
                        .iter()
                        .map(|(l, ifindex)| (l.as_raw_fd(), *ifindex)),
                );
                listen_sockets
            };

            for (addr, peer) in &global.read().await.peers {
                if let Some(password) = &peer.config.password {
                    for (l, ifindex) in &listen_sockets {
                        auth::set_md5sig(l.as_raw_fd(), addr, password, *ifindex);
                    }
                }
            }

            let mut incomings = listen_sockets
                .into_iter()
                .map(|(x, _)| {
                    tokio_stream::wrappers::TcpListenerStream::new(
                        TcpListener::from_std(x).unwrap(),
                    )
                })
                .collect::<Vec<tokio_stream::wrappers::TcpListenerStream>>();

            let (stop_tx, mut stop_rx) = tokio::sync::oneshot::channel::<()>();
            global.write().await.stop_tx = Some(stop_tx);

            loop {
                let mut fu = FuturesUnordered::new();
                for incoming in &mut incomings {
                    fu.push(incoming.next());
                }
                let bgp_listen_futures = if fu.is_empty() {
                    futures::future::Either::Left(futures::future::pending())
                } else {
                    futures::future::Either::Right(fu.next())
                };

                futures::select_biased! {
                    event = kernel_event_rx.recv().fuse() => {
                        match event {
                            Some(kernel::KernelEvent::Route(kernel::KernelRouteEvent::Add(kr))) => {
                                tables.inject_kernel_route(kr);
                            }
                            Some(kernel::KernelEvent::Route(kernel::KernelRouteEvent::Delete(kr))) => {
                                tables.withdraw_kernel_route(kr.dst, kr.prefix_len);
                            }
                            Some(kernel::KernelEvent::NexthopUpdate { addr, reachable }) => {
                                tables.update_nexthop_validity(addr, reachable);
                            }
                            Some(kernel::KernelEvent::Address(addr_event)) => {
                                tables.handle_address_event(addr_event);
                            }
                            None => {}
                        }
                    }
                    event = bfd_event_rx.recv().fuse() => {
                        if let Some(crate::bfd::BfdEvent::SessionDown { peer_addr }) = event {
                            let mut g = global.write().await;
                            if let Some(peer) = g.peers.get_mut(&peer_addr) {
                                // RFC 5882 §4.2: tear down BGP without NOTIFICATION.
                                // CloseReason::Silent closes TCP silently and suppresses GR.
                                peer.context.lock().unwrap().force_down(
                                    CloseReason::Silent,
                                    false,
                                );
                                log::info!("BFD: session down for {peer_addr}, BGP peer reset");
                            }
                        }
                    }
                    stream = bgp_listen_futures.fuse() => {
                        if let Some(Some(Ok(stream))) = stream
                            && let Some(h) = accept_connection(&global, &tables, stream, crate::fsm::Role::Passive).await
                        {
                            let arb = h.conn_arbiter.clone();
                            let join_handle = tokio::spawn(h.run(global.clone(), active_tx.clone()));
                            arb.lock().unwrap().passive_join_handle = Some(join_handle);
                        }
                    }
                    stream = active_rx.recv().fuse() => {
                        if let Some(stream) = stream
                            && let Some(h) = accept_connection(&global, &tables, stream, crate::fsm::Role::Active).await
                        {
                            let arb = h.conn_arbiter.clone();
                            let join_handle = tokio::spawn(h.run(global.clone(), active_tx.clone()));
                            arb.lock().unwrap().active_join_handle = Some(join_handle);
                        }
                    }
                    _ = (&mut stop_rx).fuse() => { break }
                }
            }
            // Close listeners by dropping incomings; clear stored FDs.
            drop(incomings);
            global.write().await.listen_sockets.clear();
        }
    }
}

async fn accept_connection(
    global: &GlobalHandle,
    tables: &TableHandle,
    stream: TcpStream,
    role: crate::fsm::Role,
) -> Option<PeerSession> {
    let remote_sockaddr = stream.peer_addr().ok()?;
    let remote_addr = remote_sockaddr.ip();
    let mut g = global.write().await;
    let is_restarting = g.selection_deferral.is_some();
    let local_cluster_ids = Arc::clone(&g.local_cluster_ids);
    let confederation = g.confederation.as_ref().map(|c| (c.id, c.members.clone()));
    let peer = match g.peers.get_mut(&remote_addr) {
        Some(peer) => {
            if !peer::accepts_local_address(
                peer.config.local_address.as_deref(),
                stream.local_addr().ok()?,
                peer.config.bind_interface.as_deref(),
            ) {
                log::warn!("mismatched local address for peer {remote_addr}");
                return None;
            }
            if peer.admin_down {
                log::warn!(
                    "admin down; ignore a new passive connection from {}",
                    remote_addr
                );
                return None;
            }
            let already_connected = {
                let arb = peer.context.lock().unwrap();
                let arb = arb.conn_arbiter.lock().unwrap();
                match role {
                    crate::fsm::Role::Active => arb.active_close_tx.is_some(),
                    crate::fsm::Role::Passive => arb.passive_close_tx.is_some(),
                }
            };
            if already_connected {
                log::warn!("already has {:?} connection {}", role, remote_addr);
                return None;
            }
            peer.state
                .fsm
                .store(SessionState::Active as u8, Ordering::Relaxed);
            peer
        }
        None => {
            let group = g.peer_group.values().find(|pg| {
                pg.dynamic_peers
                    .iter()
                    .any(|d| d.prefix.contains(&remote_addr))
            });
            let Some(group) = group else {
                log::warn!(
                    "can't find configuration a new passive connection {}",
                    remote_addr
                );
                return None;
            };
            if !peer::accepts_local_address(
                group.local_address.as_deref(),
                stream.local_addr().ok()?,
                None,
            ) {
                return None;
            }
            let params = PeerParams {
                local_address: group.local_address.clone(),
                remote_addr,
                remote_port: Global::BGP_PORT,
                expected_remote_asn: group.as_number,
                local_asn: group.local_asn,
                passive: group.passive,
                rs_client: group.route_server_client,
                route_reflector: group.route_reflector.clone(),
                delete_on_disconnected: true,
                admin_down: false,
                state: SessionState::Active,
                holdtime: group.holdtime.unwrap_or(PeerParams::DEFAULT_HOLD_TIME),
                connect_retry_time: group
                    .connect_retry_time
                    .unwrap_or(PeerParams::DEFAULT_CONNECT_RETRY_TIME),
                multihop_ttl: group.multihop_ttl,
                ttl_security: group.ttl_security,
                password: group.auth_password.clone(),
                families: group.families.clone(),
                send_max: group.send_max.clone(),
                prefix_limits: FnvHashMap::default(),
                graceful_restart: group.graceful_restart.clone(),
                llgr: group.llgr.clone(),
                bfd_config: None,
                neighbor_interface: None,
                bind_interface: None,
                // PeerGroup does not carry policy config; dynamic peers inherit
                // the global export policy (per-peer/peer-group policy inheritance
                // is not yet supported).
                export_policy: None,
            };
            g.add_peer(params, None).ok()?;
            g.peers.get_mut(&remote_addr).unwrap()
        }
    };
    if let Some(ttl) = outgoing_ttl(&peer.config) {
        let _ = auth::set_ttl(&stream, &remote_addr, ttl);
    }
    if let Some(ttl_min) = peer.config.ttl_security {
        // GTSM (RFC 5082): drop incoming packets below ttl_min.
        auth::set_min_ttl(stream.as_raw_fd(), &remote_addr, ttl_min);
    }
    let context = Arc::clone(&peer.context);
    let (close_tx, close_rx) = tokio::sync::oneshot::channel::<CloseReason>();
    {
        let ctx = context.lock().unwrap();
        let mut arb = ctx.conn_arbiter.lock().unwrap();
        match role {
            crate::fsm::Role::Active => arb.active_close_tx = Some(close_tx),
            crate::fsm::Role::Passive => arb.passive_close_tx = Some(close_tx),
        }
    }
    let peer_role = if peer.config.route_server_client {
        PeerRole::RsClient
    } else if peer.config.local_asn != 0 && peer.config.expected_remote_asn == peer.config.local_asn
    {
        if peer.config.route_reflector.route_reflector_client {
            PeerRole::IbgpRrClient
        } else {
            PeerRole::Ibgp
        }
    } else if confederation
        .as_ref()
        .is_some_and(|(_, members)| members.contains(&peer.config.expected_remote_asn))
    {
        PeerRole::ConfedEbgp
    } else {
        PeerRole::Ebgp
    };
    let cluster_id = match peer_role {
        PeerRole::Ibgp | PeerRole::IbgpRrClient => Some(
            peer.config
                .route_reflector
                .route_reflector_cluster_id
                .unwrap_or(peer.config.local_router_id),
        ),
        _ => None,
    };
    let res = PeerResources {
        local_asn: peer.config.local_asn,
        local_cap: peer.config.local_cap.to_owned(),
        is_restarting,
        role: peer_role,
        prefix_limits: peer.config.prefix_limits.clone(),
        state: peer.state.clone(),
        counter_tx: peer.counter_tx.clone(),
        counter_rx: peer.counter_rx.clone(),
        tables: tables.clone(),
        context,
        local_router_id: peer.config.local_router_id,
        cluster_id,
        local_cluster_ids,
        confederation_id: confederation.as_ref().map_or(0, |(id, _)| *id),
    };
    PeerSession::new(stream, remote_addr, role, Some(close_rx), res)
}

fn start_grpc_server(
    global: GlobalHandle,
    tables: TableHandle,
    notify: Arc<tokio::sync::Notify>,
    active_tx: mpsc::UnboundedSender<TcpStream>,
    addr: SocketAddr,
) {
    // Bind before spawning the server task, so that a bind failure stops
    // the daemon. A panic in the spawned task would not stop the process,
    // and the daemon would keep running without the API.
    let incoming = match tonic::transport::server::TcpIncoming::bind(addr) {
        // Server::serve() also sets TCP_NODELAY by default.
        Ok(incoming) => incoming.with_nodelay(Some(true)),
        Err(err) => {
            log::error!("failed to listen on grpc {addr}: {err}");
            std::process::exit(1);
        }
    };
    tokio::spawn(async move {
        if let Err(err) = tonic::transport::Server::builder()
            .add_service(GoBgpServiceServer::new(GrpcService::new(
                notify, active_tx, global, tables,
            )))
            .serve_with_incoming(incoming)
            .await
        {
            log::error!("grpc server failed: {err}");
        }
    });
}

use crate::table_manager::{PeerDownData, PeerUpData, SubscriptionId, TableManager};
// Re-export for mrt.rs and bmp.rs which import from crate::event.
pub(crate) use crate::table_manager::{
    AdjRibInChange, AdjRibOutChange, BgpEvent, LocRibChange, TableHandle,
};

pub(crate) async fn main(
    bgp: Option<config::BgpConfig>,
    bgp_path: Option<std::path::PathBuf>,
    any_peer: bool,
    is_restarting: bool,
    api_sockaddr: SocketAddr,
) {
    let (active_tx, active_rx) = mpsc::unbounded_channel();
    Global::serve(
        bgp,
        bgp_path,
        any_peer,
        is_restarting,
        active_tx,
        active_rx,
        api_sockaddr,
    )
    .await;
}

/// For an IPv6 socket, find the link-local address of the same interface.
/// Returns `None` for IPv4 sockets or if no link-local address is found.
/// For a directly-connected IPv6 peer, find the link-local address of the
/// local interface. Only looks up link-local when scope_id is non-zero
/// (indicating a directly-connected peer). Multihop peers have no
/// reachable link-local, so they get `None`.
fn find_link_local(local: &SocketAddr) -> Option<Ipv6Addr> {
    let scope_id = match local {
        SocketAddr::V6(v6) if v6.scope_id() != 0 => v6.scope_id(),
        _ => return None,
    };
    // If local address is itself link-local, use it directly.
    if let IpAddr::V6(v6) = local.ip()
        && v6.is_unicast_link_local()
    {
        return Some(v6);
    }
    // Look up the interface's link-local address.
    let name = nix::net::if_::if_indextoname(scope_id)
        .ok()
        .and_then(|c| c.into_string().ok())?;
    nix::ifaddrs::getifaddrs().ok()?.find_map(|ifa| {
        if ifa.interface_name != name {
            return None;
        }
        let addr = ifa.address?.as_sockaddr_in6()?.ip();
        if (addr.segments()[0] & 0xffc0) == 0xfe80 {
            Some(addr)
        } else {
            None
        }
    })
}

/// GR state negotiated during the last OPEN exchange.
/// Stored in DisconnectInfo so PeerSession::run can drive GrState on session drop.
#[derive(Clone)]
struct NegotiatedGr {
    /// Intersection of local and remote GR families.
    families: Vec<Family>,
    /// Restart Time from the peer's OPEN GR capability.
    restart_time: std::time::Duration,
    /// Both sides advertised the N-bit (RFC 8538): GR applies to NOTIFICATION
    /// and Hold Timer expiry in addition to unplanned TCP disconnects.
    notification_enabled: bool,
}

/// Stored in DisconnectInfo so PeerSession::run can drive GrState on session drop.
struct NegotiatedLlgr {
    /// Intersection of local and remote LLGR families, with peer-advertised stale times.
    families: Vec<(Family, std::time::Duration)>,
}

struct DisconnectInfo {
    role: crate::fsm::Role,
    remote_addr: IpAddr,
    export_map: ExportMap,
    /// Set when GR was successfully negotiated for at least one family.
    negotiated_gr: Option<NegotiatedGr>,
    /// Set when LLGR was successfully negotiated for at least one family.
    negotiated_llgr: Option<NegotiatedLlgr>,
}

/// Decide whether GR helper mode applies for a session disconnect.
///
/// RFC 4724: GR applies to unexpected TCP/IO drops.
/// RFC 8538: when the N-bit is negotiated, GR also applies to
/// NOTIFICATION (sent or received, unless Hard Reset) and Hold Timer expiry.
/// Only CEASE notifications are GR-eligible; OPEN/FSM/UPDATE errors are not.
fn gr_on_disconnect(
    shutdown: &Option<crate::fsm::SessionDownReason>,
    gr: NegotiatedGr,
) -> Option<NegotiatedGr> {
    let applies = match shutdown {
        None | Some(crate::fsm::SessionDownReason::IoError) => true,
        Some(crate::fsm::SessionDownReason::RemoteNotification(bgp::Message::Notification(
            err,
        ))) => gr.notification_enabled && !err.is_hard_reset(),
        Some(crate::fsm::SessionDownReason::LocalNotification(bgp::Message::Notification(err))) => {
            gr.notification_enabled
                && matches!(
                    err,
                    rustybgp_packet::Notification::CeaseMaxPrefixReached
                        | rustybgp_packet::Notification::CeaseAdminShutdown
                        | rustybgp_packet::Notification::CeasePeerDeconfigured
                        | rustybgp_packet::Notification::CeaseAdministrativeReset
                        | rustybgp_packet::Notification::CeaseConnectionRejected
                        | rustybgp_packet::Notification::CeaseOtherConfigurationChange
                        | rustybgp_packet::Notification::CeaseConnectionCollision
                        | rustybgp_packet::Notification::CeaseOutOfResources
                        | rustybgp_packet::Notification::CeaseHardReset
                        | rustybgp_packet::Notification::Other { code: 6, .. }
                )
                && !err.is_hard_reset()
        }
        Some(crate::fsm::SessionDownReason::HoldTimerExpired) => gr.notification_enabled,
        _ => false,
    };
    if applies { Some(gr) } else { None }
}

/// Apply outputs from [`crate::gr::RestartingDeferral::process`].
///
/// Handles FamilyDeferralComplete and EndDeferral immediately.
/// Returns `Some(duration)` when `StartDeferralTimer` was emitted so the
/// caller can spawn the timer; this avoids a circular Send dependency between
/// this function and `gr_selection_deferral_timer_expired`.
async fn process_restarting_outputs(
    outputs: Vec<crate::gr::RestartingOutput>,
    global: &GlobalHandle,
    tables: &TableHandle,
) -> Option<std::time::Duration> {
    let mut complete_families: Vec<Family> = vec![];
    let mut end_remaining: Option<Vec<Family>> = None;
    // None: no StartDeferralTimer output; Some(None): timer disabled; Some(Some(d)): start timer
    let mut start_timer: Option<Option<std::time::Duration>> = None;

    for output in outputs {
        match output {
            crate::gr::RestartingOutput::StartDeferralTimer(dur) => {
                start_timer = Some(dur);
            }
            crate::gr::RestartingOutput::FamilyDeferralComplete(family) => {
                complete_families.push(family);
            }
            crate::gr::RestartingOutput::EndDeferral(remaining) => {
                end_remaining = Some(remaining);
            }
            crate::gr::RestartingOutput::DeferFamilies(_) => {}
        }
    }

    if !complete_families.is_empty() {
        tables.end_deferral_families(&complete_families);
    }

    if let Some(remaining) = end_remaining {
        if !remaining.is_empty() {
            tables.end_deferral_families(&remaining);
        }
        let mut server = global.write().await;
        if let Some(h) = server.selection_deferral_timer.take() {
            h.abort();
        }
        server.selection_deferral = None;
        // R-bit is no longer stored in peer config; it is derived from
        // selection_deferral.is_some() at connection time (PeerFsm::on_connected).
        // Setting selection_deferral = None is sufficient.
        log::info!("graceful-restart: all peers sent EOR; cleared restarting state");
    }

    // Flatten: None (no output) and Some(None) (disabled) both mean "don't start timer".
    start_timer.flatten()
}

/// Convert plain IPv4/IPv6 NLRIs to VPNv4/VPNv6 for VRF export.
///
/// Attaches the VRF's RD, label, and export RTs (as EXTENDED_COMMUNITY) to
/// each path, then returns the translated family and updated NLRI/attrs.
type ExportedPath = (
    Family,
    Vec<packet::PathNlri>,
    Option<Arc<packet::PathAttributes>>,
);

fn vrf_export_path(
    family: Family,
    nets: Vec<packet::PathNlri>,
    attrs: Option<Arc<packet::PathAttributes>>,
    vrf: &table::Vrf,
) -> Result<ExportedPath, tonic::Status> {
    let vpn_family = match family {
        Family::IPV4 => Family::IPV4_VPN,
        Family::IPV6 => Family::IPV6_VPN,
        _ => {
            return Err(tonic::Status::new(
                tonic::Code::InvalidArgument,
                "VRF add_path only supports IPv4/IPv6 families",
            ));
        }
    };

    let vpn_nets: Vec<packet::PathNlri> = nets
        .into_iter()
        .map(|pn| {
            let vpn_nlri = match pn.nlri {
                packet::Nlri::V4(prefix) => packet::Nlri::VpnV4(packet::vpn::VpnV4Nlri {
                    labels: packet::mpls::MplsLabelStack::new(vec![vrf.label]),
                    rd: vrf.rd,
                    prefix,
                }),
                packet::Nlri::V6(prefix) => packet::Nlri::VpnV6(packet::vpn::VpnV6Nlri {
                    labels: packet::mpls::MplsLabelStack::new(vec![vrf.label]),
                    rd: vrf.rd,
                    prefix,
                }),
                other => {
                    return Err(tonic::Status::new(
                        tonic::Code::InvalidArgument,
                        format!("unsupported NLRI type for VRF export: {:?}", other),
                    ));
                }
            };
            Ok(packet::PathNlri {
                path_id: pn.path_id,
                nlri: vpn_nlri,
            })
        })
        .collect::<Result<_, _>>()?;

    let vpn_attrs = if vrf.export_rt.is_empty() {
        attrs
    } else {
        let rt_bytes: Vec<u8> = vrf
            .export_rt
            .iter()
            .flat_map(|rt| rt.iter().copied())
            .collect();
        let mut new_attrs: packet::PathAttributes = attrs.as_deref().cloned().unwrap_or_default();
        let mut data = new_attrs
            .get(packet::bgp::Attribute::EXTENDED_COMMUNITY)
            .and_then(|ec| ec.binary().cloned())
            .unwrap_or_default();
        data.extend_from_slice(&rt_bytes);
        if let Some(ec) =
            packet::Attribute::new_with_bin(packet::bgp::Attribute::EXTENDED_COMMUNITY, data)
        {
            new_attrs.insert(ec);
        }
        Some(Arc::new(new_attrs))
    };

    Ok((vpn_family, vpn_nets, vpn_attrs))
}

async fn gr_selection_deferral_timer_expired(global: GlobalHandle, tables: TableHandle) {
    let outputs = {
        let mut server = global.write().await;
        if let Some(deferral) = &mut server.selection_deferral {
            deferral.process(crate::gr::RestartingInput::TimerExpired)
        } else {
            return;
        }
    };
    // TimerExpired never produces StartDeferralTimer, so we discard the return value.
    let _ = process_restarting_outputs(outputs, &global, &tables).await;
}

fn collect_delete_families(outputs: &[crate::gr::GrOutput]) -> Vec<Family> {
    outputs
        .iter()
        .filter_map(|o| {
            if let crate::gr::GrOutput::DeleteStaleRoutes(fs) = o {
                Some(fs.as_slice())
            } else {
                None
            }
        })
        .flatten()
        .copied()
        .collect()
}

fn collect_delete_llgr_families(outputs: &[crate::gr::GrOutput]) -> Vec<Family> {
    outputs
        .iter()
        .filter_map(|o| {
            if let crate::gr::GrOutput::DeleteLlgrStaleRoutes(fs) = o {
                Some(fs.as_slice())
            } else {
                None
            }
        })
        .flatten()
        .copied()
        .collect()
}

/// Start per-family LLGR stale timers.  Marks routes LLGR-stale, drops NO_LLGR
/// routes, and spawns one oneshot timer task per family.  On expiry the task
/// calls `llgr_timer_expired`, which feeds `LlgrTimerExpired` into the GrState
/// and then calls `drop_llgr_stale_families`.
///
/// The returned Vec of `(Family, Sender)` pairs must be inserted into
/// `PeerContext::llgr_family_timers` by the caller (outside any lock held here).
fn spawn_llgr_timers(
    context: &Arc<std::sync::Mutex<PeerContext>>,
    tables: &TableHandle,
    addr: IpAddr,
    families: &[(Family, Duration)],
) -> Vec<(Family, tokio::sync::oneshot::Sender<()>)> {
    let family_keys: Vec<Family> = families.iter().map(|(f, _)| *f).collect();
    tables.mark_llgr_stale(addr, &family_keys);
    families
        .iter()
        .map(|(family, duration)| {
            let (timer_tx, timer_rx) = tokio::sync::oneshot::channel::<()>();
            let context_c = Arc::clone(context);
            let tables_c = tables.clone();
            let family = *family;
            let dur = *duration;
            tokio::spawn(async move {
                let run = match tokio::time::timeout(dur, timer_rx).await {
                    Err(_) | Ok(Ok(())) => true,
                    Ok(Err(_)) => false,
                };
                if run {
                    llgr_timer_expired(context_c, tables_c, addr, family).await;
                }
            });
            (family, timer_tx)
        })
        .collect()
}

async fn gr_restart_timer_expired(
    context: Arc<std::sync::Mutex<PeerContext>>,
    tables: TableHandle,
    addr: IpAddr,
) {
    let (delete_families, llgr_start) = {
        let mut ctx = context.lock().unwrap();
        let outputs = ctx.gr_state.process(crate::gr::GrInput::TimerExpired);
        let del = collect_delete_families(&outputs);
        let llgr = outputs.into_iter().find_map(|o| {
            if let crate::gr::GrOutput::StartLlgrTimers(fs) = o {
                Some(fs)
            } else {
                None
            }
        });
        (del, llgr)
    };
    if !delete_families.is_empty() {
        tables.drop_families(addr, &delete_families);
    }
    if let Some(families) = llgr_start {
        // GR timer expired and LLGR takes over for these families.
        let timers = spawn_llgr_timers(&context, &tables, addr, &families);
        let mut ctx = context.lock().unwrap();
        ctx.llgr_family_timers.extend(timers);
    } else {
        // GR failed without LLGR: peer never reconnected, reset RTC state.
        let mut ctx = context.lock().unwrap();
        ctx.rtc_state.process(crate::rtc::RtcInput::SessionDropped);
        ctx.cancel_rtc_timer();
    }
}

async fn llgr_timer_expired(
    context: Arc<std::sync::Mutex<PeerContext>>,
    tables: TableHandle,
    addr: IpAddr,
    family: Family,
) {
    let delete_families = {
        let mut ctx = context.lock().unwrap();
        let outputs = ctx
            .gr_state
            .process(crate::gr::GrInput::LlgrTimerExpired(family));
        collect_delete_llgr_families(&outputs)
    };
    if !delete_families.is_empty() {
        tables.drop_llgr_stale_families(addr, &delete_families);
    }
}

async fn rtc_eor_timer_expired(
    context: Arc<std::sync::Mutex<PeerContext>>,
    tables: TableHandle,
    addr: IpAddr,
) {
    let outputs = {
        let mut ctx = context.lock().unwrap();
        ctx.rtc_state.process(crate::rtc::RtcInput::TimerExpired)
    };
    for output in outputs {
        if let crate::rtc::RtcOutput::ExportFamilies(families) = output {
            tables.trigger_rtc_export(addr, families);
        }
    }
}

/// Side effects from `apply_outputs` that require mutating global peer state.
/// Returned by `apply_outputs` and processed by `process_effects` so that
/// `apply_outputs` itself has no async global dependency and is unit-testable.
enum GlobalEffect {
    /// Cancel the active-connect retry loop for this peer.
    StopActiveConnect,
    /// Peer reconnected while GR was active; drive GrState::SessionEstablished.
    GrSessionEstablished { negotiated_gr: Option<NegotiatedGr> },
    /// EOR received for a family while GR deferral timer is running.
    GrEorReceived { family: Family },
    /// RTC and VPN families were negotiated; start the 60-second EOR timer.
    RtcSessionEstablished { duration: Duration },
}

/// Sleep future for a session timer armed with `secs` seconds. Zero means the
/// timer is disabled (RFC 4271 §4.4 hold time 0), so the future never fires.
fn timer_sleep(secs: u64) -> tokio::time::Sleep {
    if secs == 0 {
        tokio::time::sleep(Duration::new(u64::MAX, 0))
    } else {
        tokio::time::sleep(Duration::from_secs(secs))
    }
}

/// Returns the families whose routes must be dropped immediately on disconnect.
///
/// GR families are preserved (routes are kept GR-stale until the restart timer
/// fires or EOR is received).  LLGR families are also preserved (routes are kept
/// LLGR-stale until the per-family timer fires).  Every other session family is
/// dropped right away.
fn families_to_drop_on_disconnect<'a>(
    session_families: impl Iterator<Item = &'a Family>,
    negotiated_gr: Option<&NegotiatedGr>,
    negotiated_llgr: Option<&NegotiatedLlgr>,
) -> Vec<Family> {
    let gr_families: FnvHashSet<Family> = negotiated_gr
        .map(|g| g.families.iter().copied().collect())
        .unwrap_or_default();
    let llgr_families: FnvHashSet<Family> = negotiated_llgr
        .map(|l| l.families.iter().map(|(f, _)| *f).collect())
        .unwrap_or_default();
    session_families
        .filter(|f| !gr_families.contains(f) && !llgr_families.contains(f))
        .copied()
        .collect()
}

/// Shared resources passed to `PeerSession::new()`.
///
/// Bundles the peer-level objects that come from `Peer` and `Global` so that
/// the session constructor does not need a long argument list.  Constructed as
/// a struct literal in `accept_connection` where all fields are already at hand.
struct PeerResources {
    local_asn: u32,
    local_cap: Vec<packet::Capability>,
    /// See `PeerSession::is_restarting`.
    is_restarting: bool,
    role: PeerRole,
    /// Per-family prefix limits from `PeerConfig`; used to initialise
    /// `PeerSession::prefix_counters` inside `new()`.
    prefix_limits: FnvHashMap<Family, u32>,
    state: Arc<PeerState>,
    counter_tx: Arc<MessageCounter>,
    counter_rx: Arc<MessageCounter>,
    tables: TableHandle,
    context: Arc<std::sync::Mutex<PeerContext>>,
    /// Local router-id used for RR ORIGINATOR_ID loop detection.
    local_router_id: Ipv4Addr,
    /// RFC 4456 cluster-id for outbound RR attribute manipulation.
    /// None for eBGP/RS-client sessions where RR logic does not apply.
    cluster_id: Option<Ipv4Addr>,
    local_cluster_ids: Arc<ArcSwap<FnvHashSet<Ipv4Addr>>>,
    /// Confederation Identifier for AS_PATH loop detection (0 = not configured).
    confederation_id: u32,
}

type CloseRxFuture = futures::future::OptionFuture<
    futures::future::Fuse<tokio::sync::oneshot::Receiver<CloseReason>>,
>;

enum Step {
    Continue,
    Terminate {
        reason: crate::fsm::SessionDownReason,
        notification: Option<bgp::Message>,
    },
}

/// Converts a looped announcement into a withdraw of the same NLRIs,
/// keeping each entry's Add-Path path ID.
fn reach_as_withdraw(reach: bgp::ReachNlri) -> packet::UnreachNlri {
    packet::UnreachNlri {
        family: reach.family,
        entries: reach.entries,
    }
}

/// I/O driver for one TCP connection (one BGP session).
///
/// Lifetime: a single BGP session — from `accept_connection` until the TCP
/// connection closes or a CEASE is received.  Runs as an independent tokio
/// task (`PeerSession::run`) and holds no reference back to the global `RwLock`
/// during normal operation; it accesses shared state only through
/// `Arc<PeerState>` (atomics), `Arc<MessageCounter>`, and
/// `Arc<Mutex<ConnArbiter>>`.
struct PeerSession {
    remote_addr: IpAddr,

    export_ctx: PeerExportContext,

    state: Arc<PeerState>,

    counter_tx: Arc<MessageCounter>,
    counter_rx: Arc<MessageCounter>,

    local_cap: Vec<packet::Capability>,
    /// True if the local router is the restarting speaker at session creation
    /// time (i.e., Global::selection_deferral was Some when the session was
    /// constructed).  Used to set the R-bit in the GR capability of the OPEN.
    is_restarting: bool,

    conn_arbiter: Arc<std::sync::Mutex<ConnArbiter>>,
    role: crate::fsm::Role,
    /// Receives a shutdown signal from an external source (collision winner or admin operation).
    close_rx: Option<tokio::sync::oneshot::Receiver<CloseReason>>,

    stream: Option<TcpStream>,
    source: FnvHashMap<Family, Arc<table::Source>>,
    peer_event_rx: Option<UnboundedReceiverStream<ToPeerEvent>>,
    tables: TableHandle,
    export_map: ExportMap,
    /// Per-family prefix counters: (max_prefixes, current_count).
    /// Created from PeerConfig::prefix_limits at session construction;
    /// counts unique prefixes currently accepted from this peer.
    prefix_counters: FnvHashMap<Family, (u32, Arc<std::sync::atomic::AtomicU64>)>,
    /// GR negotiation result from the most recent OPEN exchange.
    negotiated_gr: Option<NegotiatedGr>,
    /// LLGR negotiation result from the most recent OPEN exchange.
    negotiated_llgr: Option<NegotiatedLlgr>,
    /// Cached effective send-max per family, populated from SessionEstablished.
    /// Avoids locking conn_arbiter on every handle_prefix_update call.
    effective_max: FnvHashMap<Family, usize>,
    /// Shared cross-session state for this peer; cloned from `Peer::context`
    /// so that `PeerSession::run` can operate on `PeerContext` without taking
    /// the global write lock.
    context: Arc<std::sync::Mutex<PeerContext>>,

    /// Local router-id for RR ORIGINATOR_ID loop detection (RFC 4456 §8).
    local_router_id: Ipv4Addr,
    /// Cluster ID for outbound reflection to this peer.
    cluster_id: Option<Ipv4Addr>,
    /// Actual local RR clusters for inbound loop detection. Empty on a plain
    /// iBGP speaker; independent of the sending peer's client/non-client role.
    local_cluster_ids: Arc<ArcSwap<FnvHashSet<Ipv4Addr>>>,

    // --- session I/O state ---
    ctrl_msgs: Vec<bgp::Message>,
    codec: bgp::PeerCodec,
    keepalive_futures: FuturesUnordered<tokio::time::Sleep>,
    holdtime_futures: FuturesUnordered<tokio::time::Sleep>,
    pending: FnvHashMap<Family, crate::peer_tx::PendingTx>,
    txbuf_size: usize,
}

impl PeerSession {
    fn new(
        stream: TcpStream,
        remote_addr: IpAddr,
        role: crate::fsm::Role,
        close_rx: Option<tokio::sync::oneshot::Receiver<CloseReason>>,
        res: PeerResources,
    ) -> Option<Self> {
        let local_sockaddr = stream.local_addr().ok()?;
        let local_addr = local_sockaddr.ip();
        let link_addr = find_link_local(&local_sockaddr);

        let mut txbuf_size = 1usize << 16;
        if let Ok(r) =
            nix::sys::socket::getsockopt(&stream.as_fd(), nix::sys::socket::sockopt::SndBuf)
        {
            txbuf_size = std::cmp::min(txbuf_size, r / 2);
        }

        let export_ctx = PeerExportContext {
            role: res.role,
            local_asn: res.local_asn,
            local_addr,
            link_addr,
            confederation_id: res.confederation_id,
        };
        let codec = export_ctx.build_codec();

        let prefix_counters = res
            .prefix_limits
            .iter()
            .map(|(family, max)| {
                (
                    *family,
                    (*max, Arc::new(std::sync::atomic::AtomicU64::new(0))),
                )
            })
            .collect();

        let conn_arbiter = Arc::clone(&res.context.lock().unwrap().conn_arbiter);

        Some(PeerSession {
            remote_addr,
            export_ctx,
            state: res.state,
            counter_tx: res.counter_tx,
            counter_rx: res.counter_rx,
            local_cap: res.local_cap,
            is_restarting: res.is_restarting,
            conn_arbiter,
            role,
            close_rx,
            stream: Some(stream),
            source: FnvHashMap::default(),
            peer_event_rx: None,
            tables: res.tables,
            export_map: ExportMap::default(),
            prefix_counters,
            negotiated_gr: None,
            negotiated_llgr: None,
            effective_max: FnvHashMap::default(),
            context: res.context,
            local_router_id: res.local_router_id,
            cluster_id: res.cluster_id,
            local_cluster_ids: res.local_cluster_ids,
            ctrl_msgs: Vec::new(),
            codec,
            keepalive_futures: vec![tokio::time::sleep(Duration::new(u64::MAX, 0))]
                .into_iter()
                .collect(),
            holdtime_futures: vec![tokio::time::sleep(Duration::new(u64::MAX, 0))]
                .into_iter()
                .collect(),
            pending: FnvHashMap::default(),
            txbuf_size,
        })
    }

    /// Construct a minimal PeerSession for unit tests that do not need a real
    /// TCP connection.  `stream` is set to `None`; all I/O fields are inert.
    #[cfg(test)]
    fn new_for_test(
        remote_addr: IpAddr,
        context: Arc<std::sync::Mutex<PeerContext>>,
        tables: TableHandle,
    ) -> Self {
        use std::net::Ipv4Addr;

        let local_asn = 65001u32;
        let local_router_id = u32::from(Ipv4Addr::new(1, 0, 0, 1));
        let fsm = crate::fsm::PeerFsm::new(
            local_router_id,
            local_asn,
            vec![],
            90,
            0,
            FnvHashMap::default(),
        );
        let conn_arbiter = Arc::new(std::sync::Mutex::new(ConnArbiter::new(fsm)));
        context.lock().unwrap().conn_arbiter = Arc::clone(&conn_arbiter);

        let codec = bgp::PeerCodec::new();

        PeerSession {
            remote_addr,
            export_ctx: PeerExportContext {
                role: PeerRole::Ebgp,
                local_asn,
                local_addr: IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)),
                link_addr: None,
                confederation_id: 0,
            },
            state: Arc::new(PeerState {
                fsm: AtomicU8::new(0),
                peer_up_at: AtomicU64::new(0),
                peer_down_at: AtomicU64::new(0),
                remote_asn: AtomicU32::new(0),
                remote_id: AtomicU32::new(0),
                remote_holdtime: AtomicU16::new(0),
                remote_cap: ArcSwapOption::empty(),
                session_addrs: ArcSwapOption::empty(),
                export_policy: ArcSwapOption::empty(),
            }),
            counter_tx: Default::default(),
            counter_rx: Default::default(),
            local_cap: vec![],
            is_restarting: false,
            conn_arbiter,
            role: crate::fsm::Role::Passive,
            close_rx: None,
            stream: None,
            source: FnvHashMap::default(),
            peer_event_rx: None,
            tables,
            export_map: ExportMap::default(),
            prefix_counters: FnvHashMap::default(),
            negotiated_gr: None,
            negotiated_llgr: None,
            effective_max: FnvHashMap::default(),
            context,
            local_router_id: Ipv4Addr::new(1, 0, 0, 1),
            cluster_id: None,
            local_cluster_ids: Arc::new(ArcSwap::from_pointee(FnvHashSet::default())),
            ctrl_msgs: Vec::new(),
            codec,
            keepalive_futures: vec![tokio::time::sleep(Duration::new(u64::MAX, 0))]
                .into_iter()
                .collect(),
            holdtime_futures: vec![tokio::time::sleep(Duration::new(u64::MAX, 0))]
                .into_iter()
                .collect(),
            pending: FnvHashMap::default(),
            txbuf_size: 1 << 16,
        }
    }

    /// Return the effective send-max for `family`, using the cached value from
    /// the most recent SessionEstablished output.  Returns 1 for families where
    /// Add-Path TX was not negotiated.
    fn effective_max(&self, family: Family) -> usize {
        self.effective_max.get(&family).copied().unwrap_or(1)
    }

    /// Compute the intersection of local and remote GR families.
    /// Returns None if local_cap has no GR capability, the peer sent none,
    /// or if no families overlap.
    fn negotiate_gr(&self, remote_capabilities: &[packet::Capability]) -> Option<NegotiatedGr> {
        let (local_flags, local_families): (u8, Vec<Family>) =
            self.local_cap.iter().find_map(|c| match c {
                packet::Capability::GracefulRestart {
                    flags, families, ..
                } => Some((*flags, families.iter().map(|(f, _)| *f).collect())),
                _ => None,
            })?;

        let (peer_flags, peer_restart_time, peer_families) =
            remote_capabilities.iter().find_map(|c| match c {
                packet::Capability::GracefulRestart {
                    flags,
                    restart_time,
                    families,
                } => Some((*flags, *restart_time, families.as_slice())),
                _ => None,
            })?;

        let negotiated: Vec<Family> = local_families
            .into_iter()
            .filter(|f| peer_families.iter().any(|(pf, _)| pf == f))
            .collect();

        if negotiated.is_empty() {
            return None;
        }

        // N-bit (0x4): both sides must advertise it for RFC 8538 behavior.
        let notification_enabled = (local_flags & 0x4 != 0) && (peer_flags & 0x4 != 0);

        Some(NegotiatedGr {
            families: negotiated,
            restart_time: std::time::Duration::from_secs(peer_restart_time as u64),
            notification_enabled,
        })
    }

    /// Negotiate LLGR (RFC 9494) using local and remote LongLivedGracefulRestart capabilities.
    ///
    /// Returns Some when both sides advertise the capability with at least one family in common
    /// and the negotiated stale time is non-zero.
    ///
    /// Per RFC 9494 s3, the stale time comes from the peer's capability (how long they want us
    /// to preserve their stale routes).  When the peer sends 0 for a family, LLGR MUST NOT be
    /// activated for that family; we fall back to our locally configured time so that a peer
    /// that omits the field (effectively sending 0) does not silently disable LLGR helper mode.
    fn negotiate_llgr(&self, remote_capabilities: &[packet::Capability]) -> Option<NegotiatedLlgr> {
        let local_families: Vec<(Family, u32)> = self.local_cap.iter().find_map(|c| match c {
            packet::Capability::LongLivedGracefulRestart(v) => {
                Some(v.iter().map(|(f, _, t)| (*f, *t)).collect())
            }
            _ => None,
        })?;

        let peer_families: &[(Family, u8, u32)] =
            remote_capabilities.iter().find_map(|c| match c {
                packet::Capability::LongLivedGracefulRestart(v) => Some(v.as_slice()),
                _ => None,
            })?;

        let families: Vec<(Family, std::time::Duration)> = local_families
            .iter()
            .filter_map(|(local_f, local_time)| {
                let (f, _, peer_time) = peer_families.iter().find(|(pf, _, _)| pf == local_f)?;
                let stale_secs = if *peer_time > 0 {
                    *peer_time
                } else {
                    *local_time
                };
                if stale_secs == 0 {
                    return None;
                }
                Some((*f, std::time::Duration::from_secs(stale_secs as u64)))
            })
            .collect();

        if families.is_empty() {
            return None;
        }
        Some(NegotiatedLlgr { families })
    }

    async fn on_established(&mut self, local_sockaddr: SocketAddr, remote_sockaddr: SocketAddr) {
        let uptime = SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        self.state.peer_up_at.store(uptime, Ordering::Relaxed);
        let remote_asn = self.state.remote_asn.load(Ordering::Relaxed);
        let router_id = Ipv4Addr::from(self.state.remote_id.load(Ordering::Relaxed));

        // Collect families up front so we don't borrow self.codec across .await.
        let families: Vec<Family> = self.codec.families_iter().collect();

        // Create one Source per negotiated family so GR can stale individual families.
        for family in &families {
            self.source.insert(
                *family,
                Arc::new(table::Source::new(
                    self.remote_addr,
                    self.export_ctx.local_addr,
                    remote_asn,
                    self.export_ctx.local_asn,
                    router_id,
                    self.export_ctx.role,
                )),
            );
        }

        let mut addpath = FnvHashSet::default();
        for family in &families {
            if let Some(s) = self.codec.family_state(*family) {
                if s.addpath_rx {
                    addpath.insert(*family);
                }
                self.pending
                    .insert(*family, crate::peer_tx::PendingTx::new(s.addpath_tx));
            }
        }

        // Pre-compute effective_max per family to avoid borrowing self inside
        // the register_peer closure (which also borrows self.pending, etc.).
        let family_effective_max: FnvHashMap<Family, usize> = families
            .iter()
            .map(|f| (*f, self.effective_max(*f)))
            .collect();
        // Rebuild ExportMap with Add-Path families pre-configured.  effective_max
        // is fixed for the session lifetime; constructing once here is cleaner
        // than upgrading lazily inside process_nlri_change.
        self.export_map = ExportMap::new(
            family_effective_max
                .iter()
                .filter_map(|(f, max)| (*max > 1).then_some(*f)),
        );
        let export_policy = self
            .state
            .export_policy
            .load_full()
            .or_else(|| self.tables.export_policy.load_full());
        let rpki = self.tables.rpki.read().unwrap();
        let (rtc_awaiting_eor, rtc_active) = if self.codec.has_family(Family::RTC) {
            let ctx = self.context.lock().unwrap();
            (ctx.rtc_state.is_awaiting_eor(), ctx.rtc_state.is_active())
        } else {
            (false, false)
        };
        // RtcState can only be Active at on_established time when the peer is
        // reconnecting under GR: a normal session drop sends SessionDropped which
        // resets the state to Inactive, so Active survives only when GrHelperStarted
        // was sent instead (RFC 4684 §6 -- stale RTC routes gate the initial dump).
        // An empty filter (paths=[]) would block all VPN routes, so we only build
        // when Active.  RtcFilter::from_paths detects GR reconnect by the presence
        // of stale paths and uses only those, excluding any fresh paths the peer
        // may have sent before the new RTC EOR.
        let rtc_filter = if rtc_active {
            let paths = self.tables.collect_rtc_paths(self.remote_addr);
            Some(crate::rtc::RtcFilter::from_paths(&paths))
        } else {
            None
        };
        let peer_event_rx = self
            .tables
            .register_peer(self.remote_addr, addpath, |rtable| {
                for f in &families {
                    if rtc_awaiting_eor && crate::rtc::is_vpn_family(*f) {
                        continue;
                    }
                    let effective_max = family_effective_max.get(f).copied().unwrap_or(1);
                    let addpath_tx = self.pending.get(f).map(|p| p.addpath_tx()).unwrap_or(false);
                    let mut sink = crate::event::export::GroupedSink::new(addpath_tx);
                    for change in rtable.collect_loc_rib_paths_limited(f, effective_max) {
                        if crate::rtc::is_vpn_family(change.family)
                            && let (Some(filter), Some(best)) = (&rtc_filter, change.new_best())
                            && !filter.allows(&best.attr)
                        {
                            continue;
                        }
                        process_nlri_change(
                            &change,
                            effective_max,
                            self.remote_addr,
                            &mut self.export_map,
                            &mut sink,
                            &self.export_ctx,
                            export_policy.as_deref(),
                            self.cluster_id,
                            Some(&rpki),
                            None,
                            None,
                        );
                    }
                    if let Some(pending) = self.pending.get_mut(f) {
                        pending.buffer_messages(sink.into_messages(*f));
                    }
                }
            });
        self.peer_event_rx = Some(UnboundedReceiverStream::new(peer_event_rx));
        // Schedule EOR for each family included in the initial dump (RFC 4724 §2).
        // VPN families suppressed during RTC AwaitingEor get their EOR later from
        // do_route_refresh when the peer's RTC EOR arrives.
        for f in &families {
            if rtc_awaiting_eor && crate::rtc::is_vpn_family(*f) {
                continue;
            }
            self.pending
                .get_mut(f)
                .unwrap()
                .buffer_messages(vec![bgp::Message::eor(*f)]);
        }
        let remote_holdtime = HoldTime::new(self.state.remote_holdtime.load(Ordering::Relaxed))
            .unwrap_or(HoldTime::DISABLED);
        self.tables.peer_up(PeerUpData {
            peer_addr: remote_sockaddr.ip(),
            peer_asn: remote_asn,
            peer_id: self.state.remote_id.load(Ordering::Relaxed),
            uptime,
            local_addr: self.export_ctx.local_addr,
            local_port: local_sockaddr.port(),
            remote_port: remote_sockaddr.port(),
            sent_open: bgp::Message::Open(bgp::Open {
                as_number: remote_asn,
                holdtime: remote_holdtime,
                router_id: self.state.remote_id.load(Ordering::Relaxed),
                capability: self.local_cap.to_owned(),
            }),
            received_open: bgp::Message::Open(bgp::Open {
                as_number: remote_asn,
                holdtime: remote_holdtime,
                router_id: self.state.remote_id.load(Ordering::Relaxed),
                // Safe to unwrap: called from on_established() where
                // remote_cap has just been set by apply_outputs().
                capability: self.state.remote_cap.load().as_deref().cloned().unwrap(),
            }),
        });
    }

    async fn do_route_refresh(&mut self, family: Family) {
        if !self.pending.contains_key(&family) {
            return;
        }
        // For VPN families in Active state, build the RT filter from current adj-in RTC paths.
        // RtcFilter::from_paths uses stale-aware logic: if stale paths exist (GR reconnect
        // before new RTC EOR) it uses only those; after stale deletion it uses fresh paths.
        let rtc_filter = if crate::rtc::is_vpn_family(family) && self.codec.has_family(Family::RTC)
        {
            let is_active = {
                let ctx = self.context.lock().unwrap();
                ctx.rtc_state.is_active()
            };
            if is_active {
                let paths = self.tables.collect_rtc_paths(self.remote_addr);
                Some(crate::rtc::RtcFilter::from_paths(&paths))
            } else {
                None
            }
        } else {
            None
        };
        let export_policy = self
            .state
            .export_policy
            .load_full()
            .or_else(|| self.tables.export_policy.load_full());
        let effective_max = self.effective_max(family);
        let changes = self
            .tables
            .collect_loc_rib_paths_limited(family, effective_max);
        let rpki = self.tables.rpki.read().unwrap();
        // Re-walk the RIB under the current export policy and RTC filter.
        // process_nlri_change handles all WITHDRAW cases:
        //   - policy rejects a previously-sent route → WITHDRAW via policy_result=None
        //   - RTC filter rejects a previously-sent route → WITHDRAW via rtc_filter check
        //   - route removed from RIB (not returned here) → its ExportMap entry stays
        //     was_sent=true; the pending NlriChange withdrawal triggers WITHDRAW later
        for change in &changes {
            let Some(pending) = self.pending.get_mut(&change.family) else {
                continue;
            };
            process_nlri_change(
                change,
                effective_max,
                self.remote_addr,
                &mut self.export_map,
                pending,
                &self.export_ctx,
                export_policy.as_deref(),
                self.cluster_id,
                Some(&rpki),
                None,
                rtc_filter.as_ref(),
            );
        }
        self.pending.get_mut(&family).unwrap().schedule_eor();
    }

    async fn apply_outputs(
        &mut self,
        outputs: Vec<crate::fsm::PeerFsmOutput>,
        local_sockaddr: SocketAddr,
        remote_sockaddr: SocketAddr,
    ) -> (Step, Vec<GlobalEffect>) {
        let mut effects = Vec::new();
        let mut down_reason = None;
        let mut notification: Option<bgp::Message> = None;
        for output in outputs {
            match output {
                crate::fsm::PeerFsmOutput::Connection(_, crate::fsm::Output::SendMessage(m)) => {
                    self.ctrl_msgs.push(m);
                }
                crate::fsm::PeerFsmOutput::Connection(
                    _,
                    crate::fsm::Output::SetKeepaliveTimer(secs),
                ) => {
                    self.keepalive_futures = vec![timer_sleep(secs)].into_iter().collect();
                }
                crate::fsm::PeerFsmOutput::Connection(
                    _,
                    crate::fsm::Output::SetHoldTimer(secs),
                ) => {
                    self.holdtime_futures = vec![timer_sleep(secs)].into_iter().collect();
                }
                crate::fsm::PeerFsmOutput::Connection(
                    _,
                    crate::fsm::Output::SessionNegotiated(codec),
                ) => {
                    self.codec = codec;
                }
                crate::fsm::PeerFsmOutput::Connection(
                    _,
                    crate::fsm::Output::SessionEstablished {
                        remote_asn,
                        remote_id,
                        remote_holdtime,
                        remote_capabilities,
                        effective_max,
                    },
                ) => {
                    self.effective_max = effective_max;
                    self.state.remote_asn.store(remote_asn, Ordering::Relaxed);
                    self.state.remote_id.store(remote_id, Ordering::Relaxed);
                    self.state
                        .remote_holdtime
                        .store(remote_holdtime, Ordering::Relaxed);

                    // Compute GR/LLGR negotiation result before remote_capabilities
                    // is consumed by Arc::new below.
                    self.negotiated_gr = self.negotiate_gr(&remote_capabilities);
                    self.negotiated_llgr = self.negotiate_llgr(&remote_capabilities);
                    effects.push(GlobalEffect::GrSessionEstablished {
                        negotiated_gr: self.negotiated_gr.clone(),
                    });

                    // Advance RTC state machine.  codec already reflects the
                    // negotiated families after SessionNegotiated.
                    let rtc_families: Vec<Family> = self.codec.families_iter().collect();
                    let rtc_outputs = {
                        let mut ctx = self.context.lock().unwrap();
                        ctx.rtc_state
                            .process(crate::rtc::RtcInput::SessionEstablished {
                                negotiated_families: rtc_families,
                            })
                    };
                    for output in rtc_outputs {
                        if let crate::rtc::RtcOutput::StartTimer(dur) = output {
                            effects.push(GlobalEffect::RtcSessionEstablished { duration: dur });
                        }
                    }

                    self.state
                        .remote_cap
                        .store(Some(Arc::new(remote_capabilities)));
                    self.state.session_addrs.store(Some(Arc::new(SessionAddrs {
                        local: local_sockaddr,
                        remote_port: remote_sockaddr.port(),
                    })));
                    self.on_established(local_sockaddr, remote_sockaddr).await;
                }
                crate::fsm::PeerFsmOutput::Connection(
                    _,
                    crate::fsm::Output::SessionDown(reason, notif),
                ) => {
                    self.state.session_addrs.store(None);
                    down_reason = Some(reason);
                    notification = notif;
                }
                crate::fsm::PeerFsmOutput::Connection(_, crate::fsm::Output::StateChanged(s)) => {
                    self.state.fsm.store(u8::from(s), Ordering::Relaxed);
                }
                crate::fsm::PeerFsmOutput::Connection(
                    _,
                    crate::fsm::Output::RouteRefresh(family),
                ) => {
                    self.do_route_refresh(family).await;
                }
                crate::fsm::PeerFsmOutput::CloseConnection => {
                    down_reason = Some(crate::fsm::SessionDownReason::FsmError);
                }
                crate::fsm::PeerFsmOutput::StopActiveConnect => {
                    effects.push(GlobalEffect::StopActiveConnect);
                }
            }
        }
        if let Some(reason) = down_reason {
            (
                Step::Terminate {
                    reason,
                    notification,
                },
                effects,
            )
        } else {
            (Step::Continue, effects)
        }
    }

    async fn process_effects(&mut self, effects: Vec<GlobalEffect>, global: &GlobalHandle) {
        for effect in effects {
            match effect {
                GlobalEffect::StopActiveConnect => {
                    let mut ctx = self.context.lock().unwrap();
                    ctx.active_connect_cancel_tx.take();
                    ctx.active_connect_join_handle.take();
                }
                GlobalEffect::GrSessionEstablished { negotiated_gr } => {
                    let gr_families = negotiated_gr
                        .as_ref()
                        .map(|g| g.families.clone())
                        .unwrap_or_default();

                    // Cancel any previous restart timer (no ctx lock held across await).
                    {
                        let mut ctx = self.context.lock().unwrap();
                        ctx.cancel_gr_timer();
                    }

                    // Check global state to decide role: Restarting Speaker or Helper.
                    let (is_restarting, rd_outputs) = {
                        let mut server = global.write().await;
                        if let Some(rd) = &mut server.selection_deferral {
                            let out = rd.process(crate::gr::RestartingInput::PeerEstablished(
                                self.remote_addr,
                                gr_families.clone(),
                            ));
                            (true, out)
                        } else {
                            (false, vec![])
                        }
                    };

                    if is_restarting {
                        // Restarting Speaker: delegate EOR tracking to RestartingDeferral.
                        if let Some(dur) =
                            process_restarting_outputs(rd_outputs, global, &self.tables).await
                        {
                            let global_c = global.clone();
                            let tables_c = self.tables.clone();
                            let handle = tokio::spawn(async move {
                                tokio::time::sleep(dur).await;
                                gr_selection_deferral_timer_expired(global_c, tables_c).await;
                            })
                            .abort_handle();
                            global.write().await.selection_deferral_timer = Some(handle);
                        }
                    } else {
                        // Helper side: advance GrState (no deferral timer — restart timer
                        // started at session drop covers the full stale-route window).
                        let (delete_families, delete_llgr_families, stop_llgr) = {
                            let mut ctx = self.context.lock().unwrap();
                            let outputs = ctx
                                .gr_state
                                .process(crate::gr::GrInput::SessionEstablished { gr_families });
                            let stop = outputs
                                .iter()
                                .any(|o| matches!(o, crate::gr::GrOutput::StopLlgrTimers));
                            if stop {
                                ctx.cancel_llgr_timers();
                            }
                            (
                                collect_delete_families(&outputs),
                                collect_delete_llgr_families(&outputs),
                                stop,
                            )
                        };
                        let _ = stop_llgr; // consumed via cancel_llgr_timers above
                        if !delete_families.is_empty() {
                            self.tables
                                .drop_stale_families(self.remote_addr, &delete_families);
                        }
                        if !delete_llgr_families.is_empty() {
                            self.tables
                                .drop_llgr_stale_families(self.remote_addr, &delete_llgr_families);
                        }
                    }
                }
                GlobalEffect::GrEorReceived { family } => {
                    // Restarting Speaker path: feed into RestartingDeferral if active.
                    let rd_outputs = {
                        let mut server = global.write().await;
                        if let Some(rd) = &mut server.selection_deferral {
                            rd.process(crate::gr::RestartingInput::EorReceived(
                                self.remote_addr,
                                family,
                            ))
                        } else {
                            vec![]
                        }
                    };
                    // EorReceived never produces StartDeferralTimer.
                    let _ = process_restarting_outputs(rd_outputs, global, &self.tables).await;

                    // Helper side: GrState EOR handling (no-op when GrState is Idle).
                    let (delete_families, delete_llgr_families) = {
                        let mut ctx = self.context.lock().unwrap();
                        let outputs = ctx
                            .gr_state
                            .process(crate::gr::GrInput::EorReceived(family));
                        (
                            collect_delete_families(&outputs),
                            collect_delete_llgr_families(&outputs),
                        )
                    };
                    if !delete_families.is_empty() {
                        self.tables
                            .drop_stale_families(self.remote_addr, &delete_families);
                    }
                    if !delete_llgr_families.is_empty() {
                        self.tables
                            .drop_llgr_stale_families(self.remote_addr, &delete_llgr_families);
                    }
                }
                GlobalEffect::RtcSessionEstablished { duration } => {
                    // Cancel any leftover timer from a previous session.
                    {
                        let mut ctx = self.context.lock().unwrap();
                        ctx.cancel_rtc_timer();
                    }
                    let context_c = Arc::clone(&self.context);
                    let tables_c = self.tables.clone();
                    let remote_addr = self.remote_addr;
                    let (timer_tx, timer_rx) = tokio::sync::oneshot::channel::<()>();
                    tokio::spawn(async move {
                        // Err(_) = timeout elapsed -> fire; Ok(Err(_)) = sender dropped -> cancel.
                        let fired = match tokio::time::timeout(duration, timer_rx).await {
                            Err(_) | Ok(Ok(())) => true,
                            Ok(Err(_)) => false,
                        };
                        if fired {
                            rtc_eor_timer_expired(context_c, tables_c, remote_addr).await;
                        }
                    });
                    let mut ctx = self.context.lock().unwrap();
                    ctx.rtc_eor_timer = Some(timer_tx);
                }
            }
        }
    }

    // Returns false if a write error occurred; the caller must route
    // Input::Disconnected through the FSM in that case.
    async fn flush_tx(&mut self, stream: &mut TcpStream) -> bool {
        // 1. Flush control (open and keepalive) messages.
        let mut txbuf = bytes::BytesMut::with_capacity(self.txbuf_size);
        for _ in 0..self.ctrl_msgs.len() {
            let msg = self.ctrl_msgs.remove(0);
            let wire_count = match self.codec.encode_to(&msg, &mut txbuf) {
                Ok(n) => n,
                Err(e) => {
                    // e.g. an OPEN whose capabilities exceed 255 bytes: drop
                    // the connection rather than leave it stuck in OpenSent.
                    log::error!("{}: failed to encode message: {e}", self.remote_addr);
                    return false;
                }
            };
            (*self.counter_tx).sync_tx(&msg, wire_count);

            if txbuf.len() > self.txbuf_size {
                let buf = txbuf.freeze();
                txbuf = bytes::BytesMut::with_capacity(self.txbuf_size);
                if stream.write_all(&buf).await.is_err() {
                    return false;
                }
            }
        }
        if !txbuf.is_empty() && stream.write_all(&txbuf.freeze()).await.is_err() {
            return false;
        }

        // 2. Drain pending updates (withdrawals, reach, EOR) via peer_tx.
        txbuf = bytes::BytesMut::with_capacity(self.txbuf_size);
        let any_update_pending = self.pending.values().any(|p| !p.is_empty());
        for (family, p) in self.pending.iter_mut() {
            for msg in p.drain_messages(*family) {
                let wire_count = self.codec.encode_to(&msg, &mut txbuf).unwrap_or(1);
                self.counter_tx.sync_tx(&msg, wire_count);

                if txbuf.len() > self.txbuf_size {
                    let buf = txbuf.freeze();
                    txbuf = bytes::BytesMut::with_capacity(self.txbuf_size);
                    if stream.write_all(&buf).await.is_err() {
                        return false;
                    }
                }
            }
        }
        if !txbuf.is_empty() && stream.write_all(&txbuf.freeze()).await.is_err() {
            return false;
        }
        if any_update_pending {
            let outputs = self
                .conn_arbiter
                .lock()
                .unwrap()
                .process(self.role, crate::fsm::Input::UpdateSent);
            for output in outputs {
                if let crate::fsm::PeerFsmOutput::Connection(
                    _,
                    crate::fsm::Output::SetKeepaliveTimer(secs),
                ) = output
                {
                    self.keepalive_futures = vec![timer_sleep(secs)].into_iter().collect();
                }
            }
        }
        true
    }

    /// Returns `true` when a received announcement with `attr` has looped
    /// back to this speaker (RFC 4271 §9.1.2, RFC 4456 §8).
    fn is_looped(&self, attr: &Arc<packet::PathAttributes>) -> bool {
        if is_as_loop(
            attr,
            self.export_ctx.local_asn,
            self.export_ctx.confederation_id,
        ) {
            return true;
        }
        let local_rid = u32::from(self.local_router_id);
        let originator_loop = attr
            .get(packet::Attribute::ORIGINATOR_ID)
            .is_some_and(|a| a.value().unwrap_or(0) == local_rid);
        let cluster_loop = matches!(
            self.export_ctx.role,
            PeerRole::Ibgp | PeerRole::IbgpRrClient
        ) && {
            let local_ids = self.local_cluster_ids.load();
            !local_ids.is_empty()
                && attr.get(packet::Attribute::CLUSTER_LIST).is_some_and(|a| {
                    a.binary().is_some_and(|b| {
                        b.as_chunks::<4>()
                            .0
                            .iter()
                            .any(|c| local_ids.contains(&Ipv4Addr::new(c[0], c[1], c[2], c[3])))
                    })
                })
        };
        originator_loop || cluster_loop
    }

    /// Returns `true` if the per-peer prefix limit was exceeded (RFC 4486 §2).
    /// The caller must send a CEASE NOTIFICATION and close the session.
    async fn rx_update(
        &mut self,
        reach: Option<bgp::ReachNlri>,
        unreach: Option<packet::UnreachNlri>,
        attr: Arc<packet::PathAttributes>,
        timestamp: u32,
    ) -> bool {
        // Loop detection: the local AS (or confederation ID) in AS_PATH
        // (RFC 4271 §9.1.2), ORIGINATOR_ID equal to the local router-id, or a
        // local cluster-id in CLUSTER_LIST (RFC 4456 §8) makes the route
        // unusable. The UPDATE still replaces whatever this peer previously
        // advertised for those NLRIs, so treat it as a withdraw rather than
        // ignoring it (which would leave the stale path in the RIB).
        let (reach, looped) = match reach {
            Some(r) if self.is_looped(&attr) => (None, Some(reach_as_withdraw(r))),
            r => (r, None),
        };
        // Inject default LOCAL_PREF for iBGP announcements that omit it.
        let attr = if reach.is_some()
            && matches!(
                self.export_ctx.role,
                PeerRole::Ibgp | PeerRole::IbgpRrClient
            ) {
            inject_local_pref_if_absent(attr)
        } else {
            attr
        };
        if let Some(s) = reach {
            let family = s.family;
            let nexthop = s.nexthop;
            let source = self.source[&family].clone();
            let prefix_limit = self
                .prefix_counters
                .get(&family)
                .map(|(max, counter)| (*max, Arc::clone(counter)));
            for net in s.entries {
                if self.tables.insert_route(
                    source.clone(),
                    family,
                    net,
                    nexthop,
                    attr.clone(),
                    prefix_limit.clone(),
                    timestamp,
                ) {
                    return true;
                }
            }
        }
        for s in unreach.into_iter().chain(looped) {
            let family = s.family;
            let source = self.source[&family].clone();
            let prefix_counter = self
                .prefix_counters
                .get(&family)
                .map(|(_, counter)| Arc::clone(counter));
            for net in s.entries {
                self.tables.remove_route(
                    source.clone(),
                    family,
                    net,
                    prefix_counter.clone(),
                    timestamp,
                );
            }
        }
        false
    }

    /// Returns VPN families that need a full re-export after an RTC NLRI change.
    /// Returns the VPN families that need a full re-export when an RTC NLRI
    /// changes. Empty when RTC is not negotiated or the state machine is not yet
    /// active (AwaitingEor: the EOR handler will trigger the export instead).
    fn rtc_vpn_refresh_families(&self) -> Vec<Family> {
        if !self.codec.has_family(Family::RTC) {
            return vec![];
        }
        if !self.context.lock().unwrap().rtc_state.is_active() {
            return vec![];
        }
        self.codec
            .families_iter()
            .filter(|f| crate::rtc::is_vpn_family(*f))
            .collect()
    }

    fn handle_prefix_update(&mut self, update: Arc<table::NlriChange>) {
        if !self.codec.has_family(update.family) {
            return;
        }
        if crate::rtc::is_vpn_family(update.family) && self.codec.has_family(Family::RTC) {
            let (awaiting_eor, is_active) = {
                let ctx = self.context.lock().unwrap();
                (ctx.rtc_state.is_awaiting_eor(), ctx.rtc_state.is_active())
            };
            if awaiting_eor {
                return;
            }
            // Build the RT filter dynamically.  RtcFilter::from_paths uses stale-aware
            // logic: during GR reconnect (stale paths present, new RTC EOR not yet received)
            // it uses only the pre-disconnect stale interests, excluding fresh paths that
            // arrived before EOR.  After stale deletion (post-EOR) it uses fresh paths.
            if is_active && let Some(best) = update.new_best() {
                let paths = self.tables.collect_rtc_paths(self.remote_addr);
                let filter = crate::rtc::RtcFilter::from_paths(&paths);
                if !filter.allows(&best.attr) {
                    return;
                }
            }
        }
        let effective_max = self.effective_max(update.family);
        let Some(pending) = self.pending.get_mut(&update.family) else {
            return;
        };
        let export_policy = self
            .state
            .export_policy
            .load_full()
            .or_else(|| self.tables.export_policy.load_full());
        let rpki = export_policy
            .as_deref()
            .filter(|p| p.needs_rpki)
            .map(|_| self.tables.rpki.read().unwrap());
        // Build BMP Adj-RIB-Out context only when subscribers are present.
        let bmp_senders = self.tables.bmp_senders();
        let bmp = (!bmp_senders.is_empty()).then(|| {
            BmpAdjOut::new(
                bmp_senders,
                self.remote_addr,
                self.state.remote_asn.load(Ordering::Relaxed),
                self.state.remote_id.load(Ordering::Relaxed),
                effective_max > 1,
            )
        });
        process_nlri_change(
            &update,
            effective_max,
            self.remote_addr,
            &mut self.export_map,
            pending,
            &self.export_ctx,
            export_policy.as_deref(),
            self.cluster_id,
            rpki.as_deref(),
            bmp.as_ref(),
            None,
        );
    }

    async fn rx_msg(
        &mut self,
        global: &GlobalHandle,
        local_sockaddr: SocketAddr,
        remote_sockaddr: SocketAddr,
        msg: bgp::Message,
    ) -> Step {
        // Extract UPDATE fields before consuming msg into the FSM.
        let route_fields = match &msg {
            bgp::Message::Update(bgp::Update::Reach {
                family,
                entries,
                nexthop,
                attr,
            }) => Some((
                Some(packet::bgp::ReachNlri {
                    family: *family,
                    entries: entries.clone(),
                    nexthop: *nexthop,
                }),
                None,
                attr.clone(),
            )),
            bgp::Message::Update(bgp::Update::Unreach { family, entries }) => Some((
                None,
                Some(packet::UnreachNlri {
                    family: *family,
                    entries: entries.clone(),
                }),
                Arc::new(packet::PathAttributes::default()),
            )),
            _ => None,
        };
        let eor_family = if let bgp::Message::Update(bgp::Update::EndOfRib(f)) = &msg {
            Some(*f)
        } else {
            None
        };

        let outputs = self
            .conn_arbiter
            .lock()
            .unwrap()
            .process(self.role, crate::fsm::Input::MessageReceived(msg));
        let (step, effects) = self
            .apply_outputs(outputs, local_sockaddr, remote_sockaddr)
            .await;
        self.process_effects(effects, global).await;

        if matches!(step, Step::Terminate { .. }) {
            return step;
        }

        // For UPDATE Routes: if FSM didn't reject (no SessionDown), process routes.
        if let Some((reach, unreach, attr)) = route_fields {
            let rx_timestamp = crate::proto::unix_secs();
            if self.rx_update(reach, unreach, attr, rx_timestamp).await {
                let cease = bgp::Message::Notification(
                    rustybgp_packet::Notification::CeaseMaxPrefixReached,
                );
                return Step::Terminate {
                    reason: crate::fsm::SessionDownReason::LocalNotification(cease.clone()),
                    notification: Some(cease),
                };
            }
        }

        // For UPDATE EndOfRib: notify EOR watchers unconditionally; signal GR if negotiated.
        if let Some(family) = eor_family {
            if let Some(source) = self.source.get(&family) {
                self.tables.notify_eor(source.clone(), family);
            }
            if self.negotiated_gr.is_some() {
                self.process_effects(vec![GlobalEffect::GrEorReceived { family }], global)
                    .await;
            }
        }

        // For RTC EOR: advance state and export VPN routes if suspended.
        if eor_family == Some(Family::RTC) {
            let rtc_outputs = {
                let mut ctx = self.context.lock().unwrap();
                let outputs = ctx.rtc_state.process(crate::rtc::RtcInput::EorReceived);
                if outputs
                    .iter()
                    .any(|o| matches!(o, crate::rtc::RtcOutput::StopTimer))
                {
                    ctx.cancel_rtc_timer();
                }
                outputs
            };
            for output in rtc_outputs {
                if let crate::rtc::RtcOutput::ExportFamilies(families) = output {
                    self.tables.trigger_rtc_export(self.remote_addr, families);
                }
            }
        }

        Step::Continue
    }

    const RXBUF_SIZE: usize = 1 << 17;

    async fn run_select(
        &mut self,
        global: &GlobalHandle,
        stream: &mut TcpStream,
        rxbuf: &mut bytes::BytesMut,
        remote_sockaddr: SocketAddr,
        local_sockaddr: SocketAddr,
        mut close_rx: &mut CloseRxFuture,
    ) -> Step {
        let mut peer_event_next: futures::future::OptionFuture<_> = self
            .peer_event_rx
            .as_mut()
            .map(|rx| rx.next().fuse())
            .into();

        let interest = if self.ctrl_msgs.is_empty() {
            let mut interest = tokio::io::Interest::READABLE;
            for p in self.pending.values_mut() {
                if !p.is_empty() {
                    interest |= tokio::io::Interest::WRITABLE;
                    break;
                }
            }
            interest
        } else {
            tokio::io::Interest::READABLE | tokio::io::Interest::WRITABLE
        };

        futures::select_biased! {
            cease = close_rx => {
                match cease {
                    Some(Ok(CloseReason::AdminShutdown)) => {
                        let outputs = self.conn_arbiter.lock().unwrap().process(self.role, crate::fsm::Input::AdminShutdown);
                        let (step, effects) = self.apply_outputs(outputs, local_sockaddr, remote_sockaddr).await;
                        self.process_effects(effects, global).await;
                        if matches!(step, Step::Terminate { .. }) {
                            return step;
                        }
                    }
                    Some(Ok(CloseReason::SendMessage(msg))) => {
                        // Bypass FSM: NOTIFICATION content is pre-determined by
                        // the caller (collision subcode 7, peer delete subcode 3);
                        // Input::AdminShutdown would overwrite it with subcode 2.
                        return Step::Terminate { reason: crate::fsm::SessionDownReason::AdminShutdown, notification: Some(msg) };
                    }
                    Some(Ok(CloseReason::Silent)) => {
                        // Close TCP without sending a NOTIFICATION so the remote
                        // peer treats this as a GR restart event.
                        return Step::Terminate { reason: crate::fsm::SessionDownReason::AdminShutdown, notification: None };
                    }
                    _ => {}
                }
            }
            _ = self.holdtime_futures.next() => {
                log::warn!("{}: holdtime expired", self.remote_addr);
                let outputs = self.conn_arbiter.lock().unwrap().process(self.role, crate::fsm::Input::HoldTimerExpired);
                let (step, effects) = self.apply_outputs(outputs, local_sockaddr, remote_sockaddr).await;
                self.process_effects(effects, global).await;
                if matches!(step, Step::Terminate { .. }) {
                    return step;
                }
            }
            _ = self.keepalive_futures.next() => {
                let outputs = self.conn_arbiter.lock().unwrap().process(self.role, crate::fsm::Input::KeepaliveTimerExpired);
                let (step, effects) = self.apply_outputs(outputs, local_sockaddr, remote_sockaddr).await;
                self.process_effects(effects, global).await;
                if matches!(step, Step::Terminate { .. }) {
                    return step;
                }
            }
            msg = peer_event_next => {
                match msg {
                    Some(Some(ToPeerEvent::NlriChange(update))) => {
                        let is_rtc = update.family == Family::RTC;
                        self.handle_prefix_update(update);
                        if is_rtc {
                            for family in self.rtc_vpn_refresh_families() {
                                self.do_route_refresh(family).await;
                            }
                        }
                    }
                    Some(Some(ToPeerEvent::SoftResetOut)) => {
                        // Re-advertise all current best paths to this peer.
                        // do_route_refresh() checks SessionState::Established
                        // internally, so if the session is down (e.g. GR
                        // helper mode) this is a safe no-op.
                        for family in self.pending.keys().cloned().collect::<Vec<_>>() {
                            self.do_route_refresh(family).await;
                        }
                    }
                    Some(Some(ToPeerEvent::RouteRefreshFamilies(families))) => {
                        for family in families {
                            self.do_route_refresh(family).await;
                        }
                    }
                    Some(None) => {
                        self.peer_event_rx = None;
                    }
                    _ => {}
                }
            }
            ready = stream.ready(interest).fuse() => {
                let ready = match ready {
                    Ok(ready) => ready,
                    Err(_) => return Step::Continue,
                };

                if ready.is_readable() {
                    rxbuf.reserve(PeerSession::RXBUF_SIZE);
                    match stream.try_read_buf(rxbuf) {
                        Ok(0) => {
                            let outputs = self.conn_arbiter.lock().unwrap().process(
                                self.role,
                                crate::fsm::Input::Disconnected,
                            );
                            let (step, effects) = self.apply_outputs(outputs, local_sockaddr, remote_sockaddr).await;
                            self.process_effects(effects, global).await;
                            if matches!(step, Step::Terminate { .. }) {
                                return step;
                            }
                        }
                        Ok(_) => loop {
                                match self.codec.try_parse(rxbuf) {
                                Ok(msg) => match msg {
                                    Some(parsed) => {
                                        // Count one wire frame before validate_message moves `parsed`.
                                        (*self.counter_rx).sync_rx(&parsed);
                                        let is_ebgp = matches!(self.export_ctx.role, PeerRole::Ebgp);
                                        match bgp::validate_message(parsed, is_ebgp) {
                                            Err(notif) => {
                                                return Step::Terminate {
                                                    reason: crate::fsm::SessionDownReason::LocalNotification(bgp::Message::Notification(notif.clone())),
                                                    notification: Some(bgp::Message::Notification(notif)),
                                                };
                                            }
                                            Ok(iter) => {
                                                for msg in iter {
                                                    // Looped announcements still go through the FSM
                                                    // (hold timer); rx_update turns them into withdraws.
                                                    let step = self.rx_msg(global, local_sockaddr, remote_sockaddr, msg).await;
                                                    if matches!(step, Step::Terminate { .. }) {
                                                        return step;
                                                    }
                                                }
                                            }
                                        }
                                    }
                                    None => {
                                        // partial read
                                        break;
                                    },
                                }
                                Err(e) => {
                                    // Bypass FSM: Notification already encodes the
                                    // correct NOTIFICATION; the FSM has no
                                    // decision to make here.
                                    return Step::Terminate {
                                        reason: crate::fsm::SessionDownReason::LocalNotification(bgp::Message::Notification(e.clone())),
                                        notification: Some(bgp::Message::Notification(e)),
                                    };
                                },
                            }
                        }
                        Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {},
                        Err(_e) => {
                            let outputs = self.conn_arbiter.lock().unwrap().process(
                                self.role,
                                crate::fsm::Input::Disconnected,
                            );
                            let (step, effects) = self.apply_outputs(outputs, local_sockaddr, remote_sockaddr).await;
                            self.process_effects(effects, global).await;
                            if matches!(step, Step::Terminate { .. }) {
                                return step;
                            }
                        }
                    }
                }

                if ready.is_writable()
                    && !self.flush_tx(stream).await
                {
                    let outputs = self.conn_arbiter.lock().unwrap().process(
                        self.role,
                        crate::fsm::Input::Disconnected,
                    );
                    let (step, effects) = self.apply_outputs(outputs, local_sockaddr, remote_sockaddr).await;
                    self.process_effects(effects, global).await;
                    if matches!(step, Step::Terminate { .. }) {
                        return step;
                    }
                }

            }
        }

        Step::Continue
    }

    async fn session_loop(&mut self, global: &GlobalHandle) -> DisconnectInfo {
        let mut disconnect = DisconnectInfo {
            role: self.role,
            remote_addr: self.remote_addr,
            export_map: ExportMap::default(),
            negotiated_gr: None,
            negotiated_llgr: None,
        };
        let mut stream = self.stream.take().unwrap();
        let Ok(remote_sockaddr) = stream.peer_addr() else {
            return disconnect;
        };
        let Ok(local_sockaddr) = stream.local_addr() else {
            return disconnect;
        };

        // Kick off the OPEN exchange via the FSM.
        let outputs = self
            .conn_arbiter
            .lock()
            .unwrap()
            .process(self.role, crate::fsm::Input::Connected(self.is_restarting));
        let (_, effects) = self
            .apply_outputs(outputs, local_sockaddr, remote_sockaddr)
            .await;
        self.process_effects(effects, global).await;

        let mut rxbuf = bytes::BytesMut::with_capacity(PeerSession::RXBUF_SIZE);
        let mut close_rx: futures::future::OptionFuture<_> =
            self.close_rx.take().map(|rx| rx.fuse()).into();

        let reason = loop {
            match self
                .run_select(
                    global,
                    &mut stream,
                    &mut rxbuf,
                    remote_sockaddr,
                    local_sockaddr,
                    &mut close_rx,
                )
                .await
            {
                Step::Continue => {}
                Step::Terminate {
                    reason,
                    notification,
                } => {
                    if let Some(msg) = notification {
                        let mut txbuf = bytes::BytesMut::with_capacity(self.txbuf_size);
                        if self.codec.encode_to(&msg, &mut txbuf).is_ok()
                            && stream.write_all(&txbuf.freeze()).await.is_ok()
                        {
                            self.counter_tx.sync_tx(&msg, 1);
                        }
                    }
                    break reason;
                }
            }
        };

        let shutdown_reason = Some(reason);

        // Decide whether graceful restart applies to this disconnect before
        // the families are split into dropped and stale ones.  The split used
        // to look at the negotiated GR state, and gr_on_disconnect() was only
        // applied afterwards.  A GR peer that closed the session with a
        // NOTIFICATION (no N bit, or a Hard Reset) then had its routes marked
        // stale, but run() saw no GR state, started no restart timer, and the
        // stale routes were never removed.
        let eff_gr = self
            .negotiated_gr
            .take()
            .and_then(|gr| gr_on_disconnect(&shutdown_reason, gr));
        // LLGR follows the same eligibility rules as GR (RFC 9494 §4.2).
        let eff_llgr = if eff_gr.is_some()
            || matches!(
                shutdown_reason,
                None | Some(crate::fsm::SessionDownReason::IoError)
            ) {
            self.negotiated_llgr.take()
        } else {
            self.negotiated_llgr = None;
            None
        };

        if !self.source.is_empty() {
            let drop_families = families_to_drop_on_disconnect(
                self.source.keys(),
                eff_gr.as_ref(),
                eff_llgr.as_ref(),
            );
            let stale_families: Vec<Family> = eff_gr
                .as_ref()
                .map(|g| g.families.clone())
                .unwrap_or_default();
            // All per-family Sources share the same peer-level fields; use any for BMP.
            let any_source = self.source.values().next().unwrap().clone();
            let bmp_reason = crate::bmp::session_down_to_bmp(shutdown_reason.clone());
            self.peer_event_rx = None;
            self.tables
                .unregister_peer(self.remote_addr, &drop_families, &stale_families);
            self.tables.peer_down(PeerDownData {
                peer_addr: any_source.remote_addr,
                peer_asn: any_source.remote_asn,
                peer_id: any_source.router_id,
                uptime: self.state.peer_up_at.load(Ordering::Relaxed),
                reason: bmp_reason,
            });
        }
        disconnect.export_map = std::mem::take(&mut self.export_map);

        disconnect.negotiated_gr = eff_gr;
        disconnect.negotiated_llgr = eff_llgr;
        disconnect
    }

    async fn run(mut self, global: GlobalHandle, active_conn_tx: mpsc::UnboundedSender<TcpStream>) {
        let tables = self.tables.clone();
        let mut info = self.session_loop(&global).await;
        let remote_addr = info.remote_addr;

        // Suppress GR helper mode when the peer is admin-down: holding stale
        // routes for a peer that is intentionally disabled serves no purpose.
        if global
            .read()
            .await
            .peers
            .get(&remote_addr)
            .is_some_and(|p| p.admin_down)
        {
            info.negotiated_gr = None;
            info.negotiated_llgr = None;
        }

        // Operate on PeerContext directly via self.context — no global lock needed
        // for the ctx-only operations.
        let no_sessions = apply_disconnect(&self.context, self.remote_addr, &tables, info).await;

        // Notify RestartingDeferral that this peer has disconnected, if active.
        let rd_outputs = {
            let mut server = global.write().await;
            if let Some(rd) = &mut server.selection_deferral {
                rd.process(crate::gr::RestartingInput::PeerWithdrawn(self.remote_addr))
            } else {
                vec![]
            }
        };
        // PeerWithdrawn never produces StartDeferralTimer.
        let _ = process_restarting_outputs(rd_outputs, &global, &tables).await;

        // Peer-level operations still require the global write lock.
        let mut server = global.write().await;
        if let Some(peer) = server.peers.get_mut(&remote_addr)
            && no_sessions
        {
            if peer.config.delete_on_disconnected {
                server.peers.remove(&remote_addr);
                server.rebuild_local_cluster_ids();
            } else {
                peer.clear_session_state();
                enable_active_connect(peer, active_conn_tx);
            }
        }
    }
}

/// Cleans up after a BGP session ends: updates the FSM slot, handles the GR
/// state machine, discards the session's export_map, and returns whether this
/// was the last active session for the peer.
///
/// Extracted from `PeerSession::run()` so that both GR and non-GR paths can
/// be tested without a live TCP connection.
async fn apply_disconnect(
    context: &Arc<std::sync::Mutex<PeerContext>>,
    remote_addr: IpAddr,
    tables: &TableHandle,
    mut info: DisconnectInfo,
) -> bool {
    let mut ctx = context.lock().unwrap();

    {
        let mut arb = ctx.conn_arbiter.lock().unwrap();
        match info.role {
            crate::fsm::Role::Active => {
                arb.active_close_tx = None;
                arb.active_join_handle = None;
            }
            crate::fsm::Role::Passive => {
                arb.passive_close_tx = None;
                arb.passive_join_handle = None;
            }
        }
        // Ensure the FSM slot is cleared regardless of how the session
        // ended.  Most paths (I/O errors, hold-timer, admin-shutdown) route
        // through the FSM and clear the slot via close_connection(); this
        // call is a fallback for paths that set self.shutdown directly
        // (LocalNotification, FsmError from parse, SendMessage cease).
        // If the slot is already None process() is a no-op.
        let _ = arb.process(info.role, crate::fsm::Input::Disconnected);
    }

    if info.negotiated_gr.is_some() || info.negotiated_llgr.is_some() {
        // GR and/or LLGR active (we are the helper; the peer is the restarting speaker):
        // advance the GR state machine to arm the restart timer, then wait
        // for the peer to reconnect and re-send its routes.
        //
        // The peer crashed and its RIB is now empty.  When it reconnects it
        // must learn all routes from us again, so the next session must send
        // a full update -- exactly the same as a brand-new session.  Keeping
        // the old export_map would cause the new session to treat those routes
        // as "already sent" and skip re-advertising them to the peer, leaving
        // the peer with an incomplete RIB after recovery.  Drop it so that
        // the next session starts with a clean slate.
        //
        // The stale-route side (routes received FROM the peer) is handled
        // separately: MarkStale table events were already sent in
        // session_loop() under the same shard locks as peer_event_tx.remove(),
        // so no second pass over the table is needed here.
        ctx.cancel_gr_timer();
        // RTC: GrHelperStarted keeps Active state or resets AwaitingEor to Inactive.
        let rtc_outputs = ctx.rtc_state.process(crate::rtc::RtcInput::GrHelperStarted);
        if rtc_outputs
            .iter()
            .any(|o| matches!(o, crate::rtc::RtcOutput::StopTimer))
        {
            ctx.cancel_rtc_timer();
        }

        let llgr_params = info
            .negotiated_llgr
            .take()
            .map(|llgr| crate::gr::LlgrParams {
                families: llgr.families,
            });
        let outputs = ctx.gr_state.process(crate::gr::GrInput::SessionDropped {
            gr: info.negotiated_gr.as_ref().map(|gr| crate::gr::GrParams {
                families: gr.families.clone(),
                restart_time: gr.restart_time,
            }),
            llgr: llgr_params,
        });
        for output in &outputs {
            match output {
                crate::gr::GrOutput::StartTimer(duration) => {
                    let dur = *duration;
                    let context_c = Arc::clone(context);
                    let tables_c = tables.clone();
                    let (timer_tx, timer_rx) = tokio::sync::oneshot::channel::<()>();
                    tokio::spawn(async move {
                        let run = match tokio::time::timeout(dur, timer_rx).await {
                            Err(_) | Ok(Ok(())) => true,
                            Ok(Err(_)) => false,
                        };
                        if run {
                            gr_restart_timer_expired(context_c, tables_c, remote_addr).await;
                        }
                    });
                    ctx.gr_restart_timer = Some(timer_tx);
                }
                crate::gr::GrOutput::StartLlgrTimers(families) => {
                    // mark_llgr_stale only acquires shard locks (not PeerContext), safe here.
                    let timers = spawn_llgr_timers(context, tables, remote_addr, families);
                    ctx.llgr_family_timers.extend(timers);
                }
                _ => {}
            }
        }
        drop(info.export_map);
    } else {
        // Normal disconnect (no GR): the peer's routes were already removed
        // from the RIB in session_loop().  The next session must also send a
        // full update, so the export_map is discarded here and the next
        // session starts with an empty one.  Clean up any leftover GR state
        // from a previous cycle that never recovered.
        ctx.cancel_gr_timer();
        // RTC: complete drop -- reset state to Inactive and cancel timer.
        ctx.rtc_state.process(crate::rtc::RtcInput::SessionDropped);
        ctx.cancel_rtc_timer();
        drop(info.export_map);
    }

    // Only reset and reconnect when no PeerSession remains for this peer.
    let arb = ctx.conn_arbiter.lock().unwrap();
    arb.active_close_tx.is_none() && arb.passive_close_tx.is_none()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;
    use tokio::io::AsyncReadExt;

    #[tokio::test]
    async fn timer_sleep_zero_never_fires() {
        // Hold time 0 (RFC 4271 §4.4) must disarm the timer, not fire at once.
        let r = tokio::time::timeout(Duration::from_millis(50), timer_sleep(0)).await;
        assert!(r.is_err(), "zero-second session timer must be disabled");
    }

    #[tokio::test]
    async fn active_connect_bind_device_failure_does_not_fall_back() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut params = default_peer_params("127.0.0.1".parse().unwrap());
        params.remote_port = listener.local_addr().unwrap().port();
        params.bind_interface = Some("rbgp-no-device".into());
        params.connect_retry_time = 0;
        let (tx, mut rx) = mpsc::unbounded_channel();
        let global = make_global();
        global.write().await.add_peer(params, Some(tx)).unwrap();
        assert!(
            tokio::time::timeout(Duration::from_millis(150), listener.accept())
                .await
                .is_err(),
            "a failed device bind must not fall back to an unbound connection"
        );
        assert!(rx.try_recv().is_err());
        let join_handle = {
            let g = global.read().await;
            let mut ctx = g.peers[&"127.0.0.1".parse().unwrap()]
                .context
                .lock()
                .unwrap();
            let handle = ctx.active_connect_join_handle.take().unwrap();
            assert!(!handle.is_finished(), "socket setup errors must retry");
            ctx.active_connect_cancel_tx.take();
            handle
        };
        tokio::time::timeout(Duration::from_secs(2), join_handle)
            .await
            .expect("retry loop must remain cancellable")
            .unwrap();
    }

    #[test]
    fn local_address_config_api_validation_and_inheritance() {
        for (remote, local) in [
            ("192.0.2.1", "192.0.2.2"),
            ("2001:db8::1", "2001:db8::2"),
            ("fe80::1", "fe80::2%lo"),
            ("192.0.2.1", "0.0.0.0"),
            ("2001:db8::1", "::"),
            ("192.0.2.1", ""),
        ] {
            let text = format!(
                r#"
[config]
neighbor-address = "{remote}"
peer-as = 65001
[transport.config]
local-address = "{local}"
"#
            );
            let conf: config::Neighbor = toml::from_str(&text).unwrap();
            let params = PeerParams::try_from(&conf).unwrap();
            assert_eq!(
                params.local_address.as_deref(),
                if local.is_empty() { None } else { Some(local) }
            );
            let api = local_address_api_peer(remote, local, 179);
            let params = PeerParams::try_from(&api).unwrap();
            assert_eq!(
                params.local_address.as_deref(),
                if local.is_empty() { None } else { Some(local) }
            );
        }
        for value in [
            "garbage",
            "192.0.2.2/32",
            "2001:db8::1",
            "192.0.2.2%lo",
            "fe80::1%",
            "fe80::1%lo%extra",
        ] {
            assert!(
                PeerParams::try_from(&local_address_api_peer("192.0.2.1", value, 179)).is_err(),
                "{value}"
            );
            let mut conf = make_minimal_neighbor_config("192.0.2.1");
            conf.transport = Some(config::Transport {
                config: Some(config::TransportConfig {
                    local_address: Some(value.into()),
                    ..Default::default()
                }),
                ..Default::default()
            });
            assert!(PeerParams::try_from(&conf).is_err(), "{value}");
        }
        let mut group = make_pg_for_apply();
        group.local_address = Some("192.0.2.2".into());
        let mut params = default_peer_params("192.0.2.1".parse().unwrap());
        params.apply_peer_group(&group);
        assert_eq!(params.local_address.as_deref(), Some("192.0.2.2"));
        params.local_address = Some("0.0.0.0".into());
        params.apply_peer_group(&group);
        assert_eq!(params.local_address.as_deref(), Some("0.0.0.0"));
    }

    fn local_address_api_peer(remote: &str, local: &str, port: u16) -> api::Peer {
        api::Peer {
            conf: Some(api::PeerConf {
                neighbor_address: remote.into(),
                peer_asn: 65001,
                ..Default::default()
            }),
            transport: Some(api::Transport {
                local_address: local.into(),
                remote_port: port.into(),
                ..Default::default()
            }),
            ..Default::default()
        }
    }

    #[tokio::test]
    async fn local_address_active_socket_binding() {
        // 127.0.0.2 proves the configured address wins over OS source selection.
        for (remote, source) in [
            ("127.0.0.1", "127.0.0.2"),
            ("::1", "::1"),
            ("127.0.0.1", "0.0.0.0"),
            ("::1", "::"),
            ("::1", "0.0.0.0"),
            ("127.0.0.1", "::"),
            ("127.0.0.1", "::ffff:127.0.0.2"),
            ("127.0.0.1", ""),
        ] {
            let listener = TcpListener::bind(format!(
                "{}:0",
                if remote == "::1" { "[::1]" } else { remote }
            ))
            .await
            .unwrap();
            let addr = listener.local_addr().unwrap();
            let params =
                PeerParams::try_from(&local_address_api_peer(remote, source, addr.port())).unwrap();
            let (tx, mut rx) = mpsc::unbounded_channel();
            let global = make_global();
            global.write().await.add_peer(params, Some(tx)).unwrap();
            let (incoming, observed) =
                tokio::time::timeout(Duration::from_secs(2), listener.accept())
                    .await
                    .unwrap()
                    .unwrap();
            let outgoing = tokio::time::timeout(Duration::from_secs(2), rx.recv())
                .await
                .unwrap()
                .unwrap();
            assert_eq!(observed.ip(), outgoing.local_addr().unwrap().ip());
            if source == "127.0.0.2" || source == "::1" {
                assert_eq!(observed.ip().to_string(), source);
            }
            drop((incoming, outgoing));
        }
    }

    #[tokio::test]
    async fn local_address_bind_failure_does_not_fall_back() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let params = PeerParams::try_from(&local_address_api_peer(
            "127.0.0.1",
            "192.0.2.254",
            listener.local_addr().unwrap().port(),
        ))
        .unwrap();
        let (tx, mut rx) = mpsc::unbounded_channel();
        let global = make_global();
        global.write().await.add_peer(params, Some(tx)).unwrap();
        assert!(
            tokio::time::timeout(Duration::from_millis(150), listener.accept())
                .await
                .is_err()
        );
        assert!(rx.try_recv().is_err());
        let g = global.read().await;
        let p = g.peers.get(&"127.0.0.1".parse().unwrap()).unwrap();
        let mut ctx = p.context.lock().unwrap();
        assert!(
            !ctx.active_connect_join_handle
                .as_ref()
                .unwrap()
                .is_finished(),
            "retry loop must survive bind errors"
        );
        ctx.active_connect_cancel_tx.take();
    }

    #[tokio::test]
    async fn local_address_passive_checks_before_session_state_changes() {
        for (configured, bind_interface, accepted) in [
            (None, None, true),
            (Some("0.0.0.0"), None, true),
            (Some("127.0.0.1"), None, true),
            (Some("127.0.0.2"), None, false),
            (Some("127.0.0.2"), Some("vrf-test"), true),
        ] {
            let global = make_global();
            let tables = make_tables();
            let (client, server) = loopback_pair().await;
            let remote = client.local_addr().unwrap().ip();
            let mut params = default_peer_params(remote);
            params.local_address = configured.map(str::to_string);
            params.bind_interface = bind_interface.map(str::to_string);
            global.write().await.add_peer(params, None).unwrap();
            let session =
                accept_connection(&global, &tables, server, crate::fsm::Role::Passive).await;
            assert_eq!(
                session.is_some(),
                accepted,
                "{configured:?} {bind_interface:?}"
            );
            if !accepted {
                assert_eq!(
                    global.read().await.peers[&remote]
                        .state
                        .fsm
                        .load(Ordering::Relaxed),
                    SessionState::Idle as u8
                );
            }
        }
    }

    #[test]
    fn local_address_ipv6_scope_and_wildcard_matching() {
        let scope = nix::net::if_::if_nametoindex("lo").unwrap();
        let named = peer::local_socket_address("fe80::1%lo").unwrap();
        assert_eq!(
            named,
            peer::local_socket_address(&format!("fe80::1%{scope}")).unwrap()
        );
        assert!(peer::accepts_local_address(Some("fe80::1%lo"), named, None));
        assert!(!peer::accepts_local_address(
            Some("fe80::1%lo"),
            "[fe80::1]:179".parse().unwrap(),
            None
        ));
        assert!(peer::accepts_local_address(Some("::"), named, None));
        assert!(peer::local_socket_address("fe80::1%rustybgp-no-such-interface").is_err());
    }

    #[tokio::test]
    async fn local_address_update_restarts_idle_dial_and_reports_setting() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let (tx, mut rx) = mpsc::unbounded_channel();
        let svc = GrpcService::new(
            Arc::new(tokio::sync::Notify::new()),
            tx,
            make_global(),
            make_tables(),
        );
        let remote = "127.0.0.1".parse().unwrap();
        let initial = local_address_api_peer("127.0.0.1", "192.0.2.254", port);
        svc.add_peer(tonic::Request::new(api::AddPeerRequest {
            peer: Some(initial),
        }))
        .await
        .unwrap();
        {
            let g = svc.global.read().await;
            let report = api::Peer::from(&g.peers[&remote].view(false));
            assert_eq!(report.transport.unwrap().local_address, "192.0.2.254");
        }
        // A source-only change on an idle active peer must restart its dial loop.
        svc.update_peer(tonic::Request::new(api::UpdatePeerRequest {
            peer: Some(local_address_api_peer("127.0.0.1", "127.0.0.2", port)),
            ..Default::default()
        }))
        .await
        .unwrap();
        let (_incoming, addr) = tokio::time::timeout(Duration::from_secs(2), listener.accept())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(addr.ip().to_string(), "127.0.0.2");
        let _outgoing = tokio::time::timeout(Duration::from_secs(2), rx.recv())
            .await
            .unwrap()
            .unwrap();
        let g = svc.global.read().await;
        assert_eq!(
            api::Peer::from(&g.peers[&remote].view(false))
                .transport
                .unwrap()
                .local_address,
            "127.0.0.2"
        );
    }

    #[tokio::test]
    async fn local_address_update_tears_down_existing_session() {
        let svc = make_grpc_service();
        let mut initial = local_address_api_peer("192.0.2.1", "192.0.2.2", 179);
        initial.transport.as_mut().unwrap().passive_mode = true;
        svc.add_peer(tonic::Request::new(api::AddPeerRequest {
            peer: Some(initial.clone()),
        }))
        .await
        .unwrap();
        let (tx, mut rx) = tokio::sync::oneshot::channel();
        let remote = "192.0.2.1".parse().unwrap();
        svc.global.read().await.peers[&remote]
            .context
            .lock()
            .unwrap()
            .conn_arbiter
            .lock()
            .unwrap()
            .passive_close_tx = Some(tx);
        // Unchanged config preserves the session.
        svc.update_peer(tonic::Request::new(api::UpdatePeerRequest {
            peer: Some(initial.clone()),
            ..Default::default()
        }))
        .await
        .unwrap();
        assert!(matches!(
            rx.try_recv(),
            Err(tokio::sync::oneshot::error::TryRecvError::Empty)
        ));
        initial.transport.as_mut().unwrap().local_address = "192.0.2.3".into();
        svc.update_peer(tonic::Request::new(api::UpdatePeerRequest {
            peer: Some(initial),
            ..Default::default()
        }))
        .await
        .unwrap();
        assert!(matches!(rx.try_recv(), Ok(CloseReason::SendMessage(_))));
    }

    #[tokio::test]
    async fn local_address_peer_group_api_and_dynamic_neighbor() {
        let svc = make_grpc_service();
        let mut group = api::PeerGroup {
            conf: Some(api::PeerGroupConf {
                peer_group_name: "source".into(),
                peer_asn: 65001,
                ..Default::default()
            }),
            transport: Some(api::Transport {
                local_address: "127.0.0.2".into(),
                passive_mode: true,
                ..Default::default()
            }),
            ..Default::default()
        };
        svc.add_peer_group(tonic::Request::new(api::AddPeerGroupRequest {
            peer_group: Some(group.clone()),
        }))
        .await
        .unwrap();
        let mut request = local_address_api_peer("127.0.0.1", "", 179);
        request.conf.as_mut().unwrap().peer_group = "source".into();
        request.transport.as_mut().unwrap().passive_mode = true;
        svc.add_peer(tonic::Request::new(api::AddPeerRequest {
            peer: Some(request),
        }))
        .await
        .unwrap();
        let remote = "127.0.0.1".parse().unwrap();
        assert_eq!(
            svc.global.read().await.peers[&remote]
                .config
                .local_address
                .as_deref(),
            Some("127.0.0.2")
        );
        {
            let mut global = svc.global.write().await;
            global.peers.remove(&remote);
            global
                .peer_group
                .get_mut("source")
                .unwrap()
                .dynamic_peers
                .push(DynamicPeer {
                    prefix: "127.0.0.0/8".parse().unwrap(),
                });
        }
        let (_client, server) = loopback_pair().await;
        assert!(
            accept_connection(&svc.global, &svc.tables, server, crate::fsm::Role::Passive)
                .await
                .is_none()
        );
        assert!(
            svc.global.read().await.peers.is_empty(),
            "wrong destination must not create a dynamic peer"
        );
        group.transport.as_mut().unwrap().local_address = "127.0.0.1".into();
        svc.update_peer_group(tonic::Request::new(api::UpdatePeerGroupRequest {
            peer_group: Some(group),
            ..Default::default()
        }))
        .await
        .unwrap();
        let (_client, server) = loopback_pair().await;
        assert!(
            accept_connection(&svc.global, &svc.tables, server, crate::fsm::Role::Passive)
                .await
                .is_some()
        );
        assert_eq!(
            svc.global.read().await.peers[&remote]
                .config
                .local_address
                .as_deref(),
            Some("127.0.0.1")
        );
    }

    #[test]
    fn local_address_config_validation_and_group_conversion() {
        for local in ["192.0.2.2", "2001:db8::2", "fe80::1%lo", "", "bad-address"] {
            let text = format!(
                r#"
[global.config]
as = 65001
router-id = "192.0.2.1"
[[peer-groups]]
[peer-groups.config]
peer-group-name = "source"
[peer-groups.transport.config]
local-address = "{local}"
"#
            );
            let conf: config::BgpConfig = toml::from_str(&text).unwrap();
            assert_eq!(conf.validate().is_ok(), local != "bad-address");
            if conf.validate().is_ok() {
                let pg = PeerGroup::from(&conf.peer_groups.unwrap()[0]);
                assert_eq!(
                    pg.local_address.as_deref(),
                    if local.is_empty() { None } else { Some(local) }
                );
            }
        }
    }

    #[test]
    fn add_and_delete_peer_group_and_dynamic_neighbor() {
        let (tx, _rx) = mpsc::unbounded_channel();
        let (bfd_tx, _bfd_rx) = mpsc::unbounded_channel();
        let mut g = Global::new(tx, bfd_tx);
        let pg = || PeerGroup::from(&config::generate::PeerGroup::default());
        let net = |s: &str| packet::IpNet::from_str(s).unwrap();

        g.add_peer_group("g".to_string(), pg()).unwrap();
        assert!(matches!(
            g.add_peer_group("g".to_string(), pg()),
            Err(Error::AlreadyExists(_))
        ));

        g.add_dynamic_neighbor("g", net("10.0.0.0/24")).unwrap();
        assert!(matches!(
            g.add_dynamic_neighbor("g", net("10.0.0.0/24")),
            Err(Error::AlreadyExists(_))
        ));
        assert!(matches!(
            g.add_dynamic_neighbor("missing", net("10.0.1.0/24")),
            Err(Error::NotFound(_))
        ));
        assert_eq!(g.peer_group["g"].dynamic_peers.len(), 1);

        assert!(matches!(
            g.delete_peer_group("g"),
            Err(Error::FailedPrecondition(_))
        ));
        assert!(matches!(
            g.delete_dynamic_neighbor("g", net("10.0.1.0/24")),
            Err(Error::NotFound(_))
        ));
        g.delete_dynamic_neighbor("g", net("10.0.0.0/24")).unwrap();
        g.delete_peer_group("g").unwrap();
        assert!(matches!(g.delete_peer_group("g"), Err(Error::NotFound(_))));
    }

    fn make_global() -> GlobalHandle {
        let (tx, _rx) = mpsc::unbounded_channel();
        let (bfd_tx, _bfd_rx) = mpsc::unbounded_channel();
        let mut g = Global::new(tx, bfd_tx);
        g.asn = 65001;
        g.router_id = Ipv4Addr::new(1, 0, 0, 1);
        Arc::new(tokio::sync::RwLock::new(g))
    }

    fn make_tables() -> TableHandle {
        Arc::new(TableManager::new(1))
    }

    fn default_peer_params(remote_addr: IpAddr) -> PeerParams {
        PeerParams {
            local_address: None,
            remote_addr,
            remote_port: Global::BGP_PORT,
            expected_remote_asn: 0,
            local_asn: 0,
            passive: false,
            rs_client: false,
            route_reflector: RouteReflectorConfig::default(),
            delete_on_disconnected: false,
            admin_down: false,
            state: SessionState::Idle,
            holdtime: PeerParams::DEFAULT_HOLD_TIME,
            connect_retry_time: PeerParams::DEFAULT_CONNECT_RETRY_TIME,
            multihop_ttl: None,
            ttl_security: None,
            password: None,
            families: FnvHashMap::default(),
            send_max: FnvHashMap::default(),
            prefix_limits: FnvHashMap::default(),
            graceful_restart: None,
            llgr: None,
            bfd_config: None,
            neighbor_interface: None,
            bind_interface: None,
            export_policy: None,
        }
    }

    /// Adds an unconditional (no-condition) statement/policy pair named `name`
    /// that always resolves to `disposition`.
    fn add_simple_policy(g: &mut Global, name: &str, disposition: table::Disposition) {
        let stmt_name = format!("{name}-stmt");
        g.ptable
            .add_statement(
                &stmt_name,
                Vec::new(),
                Some(disposition),
                table::Actions::default(),
            )
            .unwrap();
        g.ptable.add_policy(name, vec![stmt_name]).unwrap();
    }

    #[tokio::test]
    async fn add_peer_resolves_export_policy_from_params() {
        let global = make_global();
        let remote_addr = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1));
        let mut g = global.write().await;
        add_simple_policy(&mut g, "p1", table::Disposition::Reject);

        let mut params = default_peer_params(remote_addr);
        params.export_policy = Some((table::Disposition::Accept, vec!["p1".to_string()]));
        g.add_peer(params, None).unwrap();

        let peer = g.peers.get(&remote_addr).unwrap();
        let assignment = peer.state.export_policy.load_full().unwrap();
        assert_eq!(assignment.policies.len(), 1);
        assert_eq!(assignment.policies[0].name.as_ref(), "p1");
    }

    #[tokio::test]
    async fn unknown_peer_is_not_found() {
        let svc = make_grpc_service();
        let address = "10.0.0.1".to_string();
        let code = svc
            .delete_peer(tonic::Request::new(api::DeletePeerRequest {
                address: address.clone(),
                ..Default::default()
            }))
            .await
            .unwrap_err()
            .code();
        assert_eq!(code, tonic::Code::NotFound);
        let code = svc
            .enable_peer(tonic::Request::new(api::EnablePeerRequest {
                address: address.clone(),
            }))
            .await
            .unwrap_err()
            .code();
        assert_eq!(code, tonic::Code::NotFound);
        let code = svc
            .disable_peer(tonic::Request::new(api::DisablePeerRequest {
                address,
                ..Default::default()
            }))
            .await
            .unwrap_err()
            .code();
        assert_eq!(code, tonic::Code::NotFound);
    }

    #[tokio::test]
    async fn set_policies_rebuilds_per_peer_export_policy() {
        let svc = make_grpc_service();
        let remote_addr = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1));
        {
            let mut g = svc.global.write().await;
            add_simple_policy(&mut g, "p1", table::Disposition::Reject);
            let mut params = default_peer_params(remote_addr);
            params.export_policy = Some((table::Disposition::Reject, vec!["p1".to_string()]));
            g.add_peer(params, None).unwrap();
        }
        let policy = |name: &str| api::Policy {
            name: name.to_string(),
            statements: vec![api::Statement {
                name: format!("{name}-new"),
                ..Default::default()
            }],
        };
        let export_policy = |svc: &GrpcService| {
            let g = svc.global.try_read().unwrap();
            g.peers[&remote_addr]
                .state
                .export_policy
                .load_full()
                .unwrap()
        };

        svc.set_policies(tonic::Request::new(api::SetPoliciesRequest {
            policies: vec![policy("p1")],
            ..Default::default()
        }))
        .await
        .unwrap();
        let a = export_policy(&svc);
        assert_eq!(a.disposition, table::Disposition::Reject);
        assert_eq!(a.policies.len(), 1);
        assert_eq!(a.policies[0].statements[0].name.as_ref(), "p1-new");

        // p1 is gone from the new table: nothing is replaced.
        assert!(
            svc.set_policies(tonic::Request::new(api::SetPoliciesRequest {
                policies: vec![policy("p2")],
                ..Default::default()
            }))
            .await
            .is_err()
        );
        assert_eq!(
            export_policy(&svc).policies[0].statements[0].name.as_ref(),
            "p1-new"
        );
        assert!(
            svc.global
                .read()
                .await
                .ptable
                .iter_policies("p2".to_string())
                .next()
                .is_none()
        );
    }

    #[tokio::test]
    async fn add_peer_without_export_policy_inherits_global() {
        let global = make_global();
        let remote_addr = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2));
        let mut g = global.write().await;
        g.add_peer(default_peer_params(remote_addr), None).unwrap();

        let peer = g.peers.get(&remote_addr).unwrap();
        assert!(peer.state.export_policy.load_full().is_none());
    }

    #[tokio::test]
    async fn add_peer_rejects_unknown_export_policy_name() {
        let global = make_global();
        let remote_addr = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 3));
        let mut g = global.write().await;

        let mut params = default_peer_params(remote_addr);
        params.export_policy = Some((
            table::Disposition::Accept,
            vec!["no-such-policy".to_string()],
        ));
        assert!(g.add_peer(params, None).is_err());
        // The peer must not be left half-added when policy resolution fails.
        assert!(!g.peers.contains_key(&remote_addr));
    }

    #[tokio::test]
    async fn add_policy_assignment_per_peer_sets_peer_state() {
        let global = make_global();
        let tables = make_tables();
        let remote_addr = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 4));
        let mut g = global.write().await;
        add_simple_policy(&mut g, "p1", table::Disposition::Reject);
        g.add_peer(default_peer_params(remote_addr), None).unwrap();

        g.add_policy_assignment(
            tables.clone(),
            api::PolicyAssignment {
                name: remote_addr.to_string(),
                direction: api::PolicyDirection::Export as i32,
                policies: vec![api::Policy {
                    name: "p1".to_string(),
                    statements: Vec::new(),
                }],
                default_action: api::RouteAction::Accept as i32,
            },
        )
        .unwrap();

        let peer = g.peers.get(&remote_addr).unwrap();
        let assignment = peer.state.export_policy.load_full().unwrap();
        assert_eq!(assignment.policies[0].name.as_ref(), "p1");
        // The global slot must stay untouched by a per-peer assignment.
        assert!(tables.export_policy.load_full().is_none());
    }

    #[tokio::test]
    async fn add_policy_assignment_name_global_is_treated_as_global() {
        let global = make_global();
        let tables = make_tables();
        let mut g = global.write().await;
        add_simple_policy(&mut g, "p1", table::Disposition::Reject);

        // "global" must not be parsed as a peer address (GoBGP's GLOBAL_RIB_NAME).
        g.add_policy_assignment(
            tables.clone(),
            api::PolicyAssignment {
                name: "global".to_string(),
                direction: api::PolicyDirection::Export as i32,
                policies: vec![api::Policy {
                    name: "p1".to_string(),
                    statements: Vec::new(),
                }],
                default_action: api::RouteAction::Accept as i32,
            },
        )
        .unwrap();

        let assignment = tables.export_policy.load_full().unwrap();
        assert_eq!(assignment.policies[0].name.as_ref(), "p1");
    }

    #[tokio::test]
    async fn add_policy_assignment_rejects_per_peer_import() {
        let global = make_global();
        let tables = make_tables();
        let remote_addr = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 5));
        let mut g = global.write().await;
        add_simple_policy(&mut g, "p1", table::Disposition::Reject);
        g.add_peer(default_peer_params(remote_addr), None).unwrap();

        let result = g.add_policy_assignment(
            tables,
            api::PolicyAssignment {
                name: remote_addr.to_string(),
                direction: api::PolicyDirection::Import as i32,
                policies: vec![api::Policy {
                    name: "p1".to_string(),
                    statements: Vec::new(),
                }],
                default_action: api::RouteAction::Accept as i32,
            },
        );
        assert!(result.is_err());
    }

    #[tokio::test]
    async fn add_policy_assignment_rejects_unknown_peer_address() {
        let global = make_global();
        let tables = make_tables();
        let mut g = global.write().await;
        add_simple_policy(&mut g, "p1", table::Disposition::Reject);

        let result = g.add_policy_assignment(
            tables,
            api::PolicyAssignment {
                name: "10.0.0.9".to_string(),
                direction: api::PolicyDirection::Export as i32,
                policies: vec![api::Policy {
                    name: "p1".to_string(),
                    statements: Vec::new(),
                }],
                default_action: api::RouteAction::Accept as i32,
            },
        );
        assert!(result.is_err());
    }

    #[tokio::test]
    async fn delete_policy_refuses_when_referenced_by_peer() {
        let global = make_global();
        let tables = make_tables();
        let remote_addr = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 6));
        let mut g = global.write().await;
        add_simple_policy(&mut g, "p1", table::Disposition::Reject);
        let mut params = default_peer_params(remote_addr);
        params.export_policy = Some((table::Disposition::Accept, vec!["p1".to_string()]));
        g.add_peer(params, None).unwrap();

        let result = g.delete_policy(tables, "p1", false, false, vec![]);
        assert!(matches!(
            result,
            Err(Error::Table(table::TableError::StillInUse(_)))
        ));
    }

    #[tokio::test]
    async fn delete_policy_succeeds_when_unreferenced() {
        let global = make_global();
        let tables = make_tables();
        let remote_addr = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 7));
        let mut g = global.write().await;
        add_simple_policy(&mut g, "p1", table::Disposition::Reject);
        g.add_peer(default_peer_params(remote_addr), None).unwrap();

        g.delete_policy(tables, "p1", false, false, vec![]).unwrap();
    }

    #[tokio::test]
    async fn delete_policy_all_refuses_when_referenced_by_peer() {
        let global = make_global();
        let tables = make_tables();
        let remote_addr = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 8));
        let mut g = global.write().await;
        add_simple_policy(&mut g, "p1", table::Disposition::Reject);
        let mut params = default_peer_params(remote_addr);
        params.export_policy = Some((table::Disposition::Accept, vec!["p1".to_string()]));
        g.add_peer(params, None).unwrap();

        let result = g.delete_policy(tables, "p1", false, true, vec![]);
        assert!(matches!(
            result,
            Err(Error::Table(table::TableError::StillInUse(_)))
        ));
        let peer = g.peers.get(&remote_addr).unwrap();
        assert!(
            peer.state.export_policy.load_full().is_some(),
            "rejected deletion must not clear the peer's override"
        );
    }

    #[tokio::test]
    async fn delete_policy_all_leaves_unrelated_peer_overrides_untouched() {
        let global = make_global();
        let tables = make_tables();
        let addr_a = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 9));
        let addr_b = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 10));
        let mut g = global.write().await;
        add_simple_policy(&mut g, "p1", table::Disposition::Reject);
        add_simple_policy(&mut g, "p2", table::Disposition::Accept);
        g.add_peer(default_peer_params(addr_a), None).unwrap();
        let mut params_b = default_peer_params(addr_b);
        params_b.export_policy = Some((table::Disposition::Accept, vec!["p2".to_string()]));
        g.add_peer(params_b, None).unwrap();

        g.delete_policy(tables, "p1", false, true, vec![]).unwrap();

        let peer_b = g.peers.get(&addr_b).unwrap();
        assert!(
            peer_b.state.export_policy.load_full().is_some(),
            "peer override for an unrelated policy must survive"
        );
    }

    #[tokio::test]
    async fn add_policy_refuses_to_merge_when_referenced_by_peer() {
        let global = make_global();
        let remote_addr = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 11));
        let mut g = global.write().await;
        add_simple_policy(&mut g, "p1", table::Disposition::Reject);
        g.ptable
            .add_statement(
                "extra-stmt",
                Vec::new(),
                Some(table::Disposition::Accept),
                table::Actions::default(),
            )
            .unwrap();
        let mut params = default_peer_params(remote_addr);
        params.export_policy = Some((table::Disposition::Accept, vec!["p1".to_string()]));
        g.add_peer(params, None).unwrap();

        let result = g.add_policy("p1", vec!["extra-stmt".to_string()]);
        assert!(matches!(
            result,
            Err(Error::Table(table::TableError::StillInUse(_)))
        ));
    }

    #[tokio::test]
    async fn list_defined_set_filters_by_name() {
        let svc = make_grpc_service();
        for (name, prefix) in [("ps1", "10.0.0.0/24"), ("ps2", "10.1.0.0/24")] {
            svc.add_defined_set(tonic::Request::new(api::AddDefinedSetRequest {
                defined_set: Some(api::DefinedSet {
                    defined_type: api::DefinedType::Prefix as i32,
                    name: name.to_string(),
                    list: Vec::new(),
                    prefixes: vec![api::Prefix {
                        ip_prefix: prefix.to_string(),
                        mask_length_min: 24,
                        mask_length_max: 24,
                    }],
                }),
                replace: false,
            }))
            .await
            .unwrap();
        }

        let req = tonic::Request::new(api::ListDefinedSetRequest {
            defined_type: api::DefinedType::Prefix as i32,
            name: "ps1".to_string(),
        });
        let stream = svc.list_defined_set(req).await.unwrap().into_inner();
        let names: Vec<String> = stream
            .collect::<Vec<_>>()
            .await
            .into_iter()
            .filter_map(|r| r.ok()?.defined_set)
            .map(|d| d.name)
            .collect();
        assert_eq!(names, vec!["ps1".to_string()]);
    }

    /// Unlike GoBGP, an unspecified `name` lists only the global assignment.
    /// GoBGP additionally lists every route-server-client peer's export
    /// override here, but not a regular peer's -- an inconsistency this
    /// project chose not to replicate.
    #[tokio::test]
    async fn list_policy_assignment_unspecified_name_excludes_peers() {
        let svc = make_grpc_service();
        let remote_addr = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 12));
        {
            let mut g = svc.global.write().await;
            add_simple_policy(&mut g, "p1", table::Disposition::Reject);
            let mut params = default_peer_params(remote_addr);
            params.rs_client = true;
            params.export_policy = Some((table::Disposition::Accept, vec!["p1".to_string()]));
            g.add_peer(params, None).unwrap();
        }

        let req = tonic::Request::new(api::ListPolicyAssignmentRequest {
            name: String::new(),
            direction: api::PolicyDirection::Unspecified as i32,
        });
        let stream = svc.list_policy_assignment(req).await.unwrap().into_inner();
        let names: Vec<String> = stream
            .collect::<Vec<_>>()
            .await
            .into_iter()
            .filter_map(|r| r.ok()?.assignment)
            .map(|a| a.name)
            .collect();
        assert!(
            !names.contains(&remote_addr.to_string()),
            "peer assignments must not leak into the unspecified-name query: {:?}",
            names
        );
    }

    #[test]
    fn peer_params_from_config_neighbor_extracts_export_policy() {
        let mut n = make_minimal_neighbor_config("10.0.0.1");
        n.apply_policy = Some(config::generate::ApplyPolicy {
            config: Some(config::generate::ApplyPolicyConfig {
                export_policy_list: Some(vec!["p1".to_string()]),
                default_export_policy: Some(config::DefaultPolicyType::RejectRoute),
                ..Default::default()
            }),
            ..Default::default()
        });
        let params = PeerParams::try_from(&n).unwrap();
        let (disposition, names) = params.export_policy.unwrap();
        assert_eq!(disposition, table::Disposition::Reject);
        assert_eq!(names, vec!["p1".to_string()]);
    }

    #[test]
    fn peer_params_from_config_bfd_defaults_and_port() {
        // Omitted intervals and multiplier select the defaults.
        let mut n = make_minimal_neighbor_config("10.0.0.1");
        n.bfd = Some(config::Bfd {
            config: Some(config::BfdConfig {
                enabled: Some(true),
                ..Default::default()
            }),
            ..Default::default()
        });
        let params = PeerParams::try_from(&n).unwrap();
        let bfd = params.bfd_config.unwrap();
        assert_eq!(bfd.desired_min_tx_interval_us, 1_000_000);
        assert_eq!(bfd.required_min_rx_interval_us, 1_000_000);
        assert_eq!(bfd.detect_multiplier, 3);
        assert_eq!(bfd.port, 0);

        // Set values, including the port, are used as they are.
        n.bfd = Some(config::Bfd {
            config: Some(config::BfdConfig {
                enabled: Some(true),
                port: Some(4784),
                desired_minimum_tx_interval: Some(300_000),
                required_minimum_receive: Some(200_000),
                detection_multiplier: Some(5),
            }),
            ..Default::default()
        });
        let params = PeerParams::try_from(&n).unwrap();
        let bfd = params.bfd_config.unwrap();
        assert_eq!(bfd.desired_min_tx_interval_us, 300_000);
        assert_eq!(bfd.required_min_rx_interval_us, 200_000);
        assert_eq!(bfd.detect_multiplier, 5);
        assert_eq!(bfd.port, 4784);
    }

    #[test]
    fn peer_params_from_config_neighbor_without_apply_policy_is_none() {
        let n = make_minimal_neighbor_config("10.0.0.1");
        let params = PeerParams::try_from(&n).unwrap();
        assert!(params.export_policy.is_none());
    }

    /// Returns (client_stream, server_stream) connected over loopback.
    /// Pass `server_stream` to `accept_connection`; `remote_addr` is
    /// `client_stream.local_addr().ip()`.
    async fn loopback_pair() -> (tokio::net::TcpStream, tokio::net::TcpStream) {
        loopback_pair_on("127.0.0.1:0").await
    }

    async fn loopback_pair_on(bind: &str) -> (tokio::net::TcpStream, tokio::net::TcpStream) {
        let listener = tokio::net::TcpListener::bind(bind).await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (client, server) =
            tokio::join!(tokio::net::TcpStream::connect(addr), listener.accept(),);
        (client.unwrap(), server.unwrap().0)
    }

    #[tokio::test]
    async fn accept_connection_ttl_policy() {
        // Use a non-default initial TTL to verify iBGP preserves the socket
        // setting, including when the peer overrides the global local AS.
        let cases = [
            (0, 65001, None, None, 73),
            (0, 65001, Some(7), None, 73),
            (9002, 9002, None, None, 73),
            (9002, 65001, None, None, 1),
            (0, 65002, None, None, 1),
            (0, 65002, Some(7), None, 7),
            (0, 65001, None, Some(200), 255),
            (0, 65002, Some(7), Some(200), 255),
        ];
        // IPv6 sessions must set the hop limit, not IP_TTL.
        let ttl_of = |s: &tokio::net::TcpStream| {
            let s = socket2::SockRef::from(s);
            match s.local_addr().unwrap().is_ipv6() {
                true => s.unicast_hops_v6().unwrap(),
                false => s.ttl_v4().unwrap(),
            }
        };
        for (bind, role) in [
            ("127.0.0.1:0", crate::fsm::Role::Active),
            ("127.0.0.1:0", crate::fsm::Role::Passive),
            ("[::1]:0", crate::fsm::Role::Active),
            ("[::1]:0", crate::fsm::Role::Passive),
        ] {
            for (local_asn, remote_asn, multihop_ttl, ttl_security, expected) in cases {
                let global = make_global();
                let tables = make_tables();
                let (client, server) = loopback_pair_on(bind).await;
                let remote = client.local_addr().unwrap().ip();
                auth::set_ttl(&server, &remote, 73).unwrap();
                let mut params = default_peer_params(client.local_addr().unwrap().ip());
                params.local_asn = local_asn;
                params.expected_remote_asn = remote_asn;
                params.multihop_ttl = multihop_ttl;
                params.ttl_security = ttl_security;
                global.write().await.add_peer(params, None).unwrap();

                let session = accept_connection(&global, &tables, server, role)
                    .await
                    .unwrap();
                assert_eq!(
                    ttl_of(session.stream.as_ref().unwrap()),
                    expected,
                    "{bind} {role:?}: local AS {local_asn}, remote AS {remote_asn}, multihop {multihop_ttl:?}, GTSM {ttl_security:?}"
                );
            }
        }
    }

    #[tokio::test]
    async fn accept_known_peer_passive() {
        let global = make_global();
        let tables = make_tables();
        let (client, server) = loopback_pair().await;
        let remote_addr = client.local_addr().unwrap().ip();

        {
            let mut g = global.write().await;
            g.add_peer(default_peer_params(remote_addr), None).unwrap();
        }

        let h = accept_connection(&global, &tables, server, crate::fsm::Role::Passive).await;
        assert!(h.is_some());

        let g = global.read().await;
        let peer = g.peers.get(&remote_addr).unwrap();
        assert_eq!(
            peer.state.fsm.load(Ordering::Relaxed),
            SessionState::Active as u8
        );
        assert!(
            peer.context
                .lock()
                .unwrap()
                .conn_arbiter
                .lock()
                .unwrap()
                .passive_close_tx
                .is_some()
        );
    }

    #[tokio::test]
    async fn accept_known_peer_active() {
        let global = make_global();
        let tables = make_tables();
        let (client, server) = loopback_pair().await;
        let remote_addr = client.local_addr().unwrap().ip();

        {
            let mut g = global.write().await;
            g.add_peer(default_peer_params(remote_addr), None).unwrap();
        }

        let h = accept_connection(&global, &tables, server, crate::fsm::Role::Active).await;
        assert!(h.is_some());

        let g = global.read().await;
        let peer = g.peers.get(&remote_addr).unwrap();
        assert!(
            peer.context
                .lock()
                .unwrap()
                .conn_arbiter
                .lock()
                .unwrap()
                .active_close_tx
                .is_some()
        );
    }

    #[tokio::test]
    async fn accept_admin_down_peer_rejected() {
        let global = make_global();
        let tables = make_tables();
        let (client, server) = loopback_pair().await;
        let remote_addr = client.local_addr().unwrap().ip();

        {
            let mut g = global.write().await;
            g.add_peer(
                PeerParams {
                    local_address: None,
                    admin_down: true,
                    ..default_peer_params(remote_addr)
                },
                None,
            )
            .unwrap();
        }

        let h = accept_connection(&global, &tables, server, crate::fsm::Role::Passive).await;
        assert!(h.is_none());
    }

    #[tokio::test]
    async fn accept_already_connected_peer_rejected() {
        let global = make_global();
        let tables = make_tables();
        let (client, server) = loopback_pair().await;
        let remote_addr = client.local_addr().unwrap().ip();

        {
            let mut g = global.write().await;
            g.add_peer(default_peer_params(remote_addr), None).unwrap();
            let (tx, _rx) = tokio::sync::oneshot::channel::<CloseReason>();
            g.peers
                .get_mut(&remote_addr)
                .unwrap()
                .context
                .lock()
                .unwrap()
                .conn_arbiter
                .lock()
                .unwrap()
                .passive_close_tx = Some(tx);
        }

        let h = accept_connection(&global, &tables, server, crate::fsm::Role::Passive).await;
        assert!(h.is_none());
    }

    #[tokio::test]
    async fn accept_unknown_peer_no_dynamic_config_rejected() {
        let global = make_global();
        let tables = make_tables();
        let (_client, server) = loopback_pair().await;

        let h = accept_connection(&global, &tables, server, crate::fsm::Role::Passive).await;
        assert!(h.is_none());
    }

    // --- Confederation tests ---

    #[test]
    fn confederation_api_parses_id_and_members() {
        let (tx, _rx) = mpsc::unbounded_channel();
        let (bfd_tx, _bfd_rx) = mpsc::unbounded_channel();
        let mut g = Global::new(tx, bfd_tx);
        g.asn = 65001;
        let conf = api::Confederation {
            enabled: true,
            identifier: 65000,
            member_as_list: vec![65001, 65002, 65003],
        };
        if let Some(c) = Some(conf).filter(|c| c.enabled && c.identifier != 0) {
            g.confederation = Some(ConfederationConfig {
                id: c.identifier,
                members: c.member_as_list.into_iter().collect(),
            });
        }
        let conf = g.confederation.as_ref().unwrap();
        assert_eq!(conf.id, 65000);
        assert!(conf.members.contains(&65001));
        assert!(conf.members.contains(&65002));
        assert!(conf.members.contains(&65003));
    }

    #[test]
    fn confederation_api_disabled_flag_ignored() {
        let (tx, _rx) = mpsc::unbounded_channel();
        let (bfd_tx, _bfd_rx) = mpsc::unbounded_channel();
        let mut g = Global::new(tx, bfd_tx);
        g.asn = 65001;
        let conf = api::Confederation {
            enabled: false,
            identifier: 65000,
            member_as_list: vec![65002],
        };
        if let Some(c) = Some(conf).filter(|c| c.enabled && c.identifier != 0) {
            g.confederation = Some(ConfederationConfig {
                id: c.identifier,
                members: c.member_as_list.into_iter().collect(),
            });
        }
        assert!(g.confederation.is_none());
    }

    #[test]
    fn confederation_config_parses_id_and_members() {
        let conf_config = config::generate::ConfederationConfig {
            enabled: Some(true),
            identifier: Some(65000),
            member_as_list: Some(vec![65001, 65002]),
        };
        let (tx, _rx) = mpsc::unbounded_channel();
        let (bfd_tx, _bfd_rx) = mpsc::unbounded_channel();
        let mut g = Global::new(tx, bfd_tx);
        g.asn = 65001;
        if let Some((id, c)) = conf_config
            .enabled
            .filter(|&e| e)
            .and(conf_config.identifier.filter(|&id| id != 0))
            .map(|id| (id, &conf_config))
        {
            g.confederation = Some(ConfederationConfig {
                id,
                members: c
                    .member_as_list
                    .as_deref()
                    .unwrap_or(&[])
                    .iter()
                    .copied()
                    .collect(),
            });
        }
        let conf = g.confederation.as_ref().unwrap();
        assert_eq!(conf.id, 65000);
        assert!(conf.members.contains(&65001));
        assert!(conf.members.contains(&65002));
    }

    #[tokio::test]
    async fn accept_confed_ebgp_peer_gets_confed_role() {
        let global = make_global();
        let tables = make_tables();
        let (client, server) = loopback_pair().await;
        let remote_addr = client.local_addr().unwrap().ip();

        {
            let mut g = global.write().await;
            g.confederation = Some(ConfederationConfig {
                id: 65000,
                members: [65002].into_iter().collect(),
            });
            g.add_peer(
                PeerParams {
                    local_address: None,
                    expected_remote_asn: 65002,
                    local_asn: 65001,
                    ..default_peer_params(remote_addr)
                },
                None,
            )
            .unwrap();
        }

        let session = accept_connection(&global, &tables, server, crate::fsm::Role::Passive).await;
        assert!(session.is_some());
        assert_eq!(
            session.unwrap().export_ctx.role,
            PeerRole::ConfedEbgp,
            "peer in confederation member AS must get ConfedEbgp role"
        );
    }

    #[tokio::test]
    async fn accept_non_member_peer_gets_ebgp_role() {
        let global = make_global();
        let tables = make_tables();
        let (client, server) = loopback_pair().await;
        let remote_addr = client.local_addr().unwrap().ip();

        {
            let mut g = global.write().await;
            g.confederation = Some(ConfederationConfig {
                id: 65000,
                members: [65002].into_iter().collect(),
            });
            g.add_peer(
                PeerParams {
                    local_address: None,
                    expected_remote_asn: 65099,
                    local_asn: 65001,
                    ..default_peer_params(remote_addr)
                },
                None,
            )
            .unwrap();
        }

        let session = accept_connection(&global, &tables, server, crate::fsm::Role::Passive).await;
        assert!(session.is_some());
        assert_eq!(
            session.unwrap().export_ctx.role,
            PeerRole::Ebgp,
            "peer outside confederation must remain Ebgp"
        );
    }

    #[test]
    fn external_peer_gets_confederation_id_as_local_asn() {
        // RFC 5065 §4: OPEN my_as for non-member peers must be confederation id.
        let (tx, _rx) = mpsc::unbounded_channel();
        let (bfd_tx, _bfd_rx) = mpsc::unbounded_channel();
        let mut g = Global::new(tx, bfd_tx);
        g.asn = 65001;
        g.router_id = Ipv4Addr::new(1, 0, 0, 1);
        g.confederation = Some(ConfederationConfig {
            id: 65000,
            members: [65001, 65002].into_iter().collect(),
        });
        let addr: IpAddr = "127.0.0.1".parse().unwrap();
        g.add_peer(
            PeerParams {
                local_address: None,
                expected_remote_asn: 65100,
                ..default_peer_params(addr)
            },
            None,
        )
        .unwrap();
        let peer = g.peers.get(&addr).unwrap();
        assert_eq!(
            peer.config.local_asn, 65000,
            "external peer must advertise confederation id in OPEN"
        );
    }

    #[tokio::test]
    async fn accept_dynamic_peer_added() {
        let global = make_global();
        let tables = make_tables();
        let (client, server) = loopback_pair().await;
        let remote_addr = client.local_addr().unwrap().ip();

        {
            let mut g = global.write().await;
            g.peer_group.insert(
                "test-group".to_string(),
                PeerGroup {
                    local_address: None,
                    as_number: 65002,
                    dynamic_peers: vec![DynamicPeer {
                        prefix: packet::IpNet::new(remote_addr, 32),
                    }],
                    route_server_client: false,
                    holdtime: None,
                    local_asn: 0,
                    passive: false,
                    route_reflector: RouteReflectorConfig::default(),
                    multihop_ttl: None,
                    ttl_security: None,
                    auth_password: None,
                    connect_retry_time: None,
                    families: FnvHashMap::default(),
                    send_max: FnvHashMap::default(),
                    graceful_restart: None,
                    llgr: None,
                },
            );
        }

        let h = accept_connection(&global, &tables, server, crate::fsm::Role::Passive).await;
        assert!(h.is_some());

        let g = global.read().await;
        assert!(g.peers.contains_key(&remote_addr));
        let peer = g.peers.get(&remote_addr).unwrap();
        assert!(peer.config.delete_on_disconnected);
    }

    #[tokio::test]
    async fn dynamic_peer_inherits_all_group_fields() {
        let global = make_global();
        let tables = make_tables();
        let (client, server) = loopback_pair().await;
        let remote_addr = client.local_addr().unwrap().ip();
        let cluster_id: Ipv4Addr = "1.2.3.4".parse().unwrap();

        {
            let mut g = global.write().await;
            g.peer_group.insert(
                "full-group".to_string(),
                PeerGroup {
                    local_address: None,
                    as_number: 65002,
                    dynamic_peers: vec![DynamicPeer {
                        prefix: packet::IpNet::new(remote_addr, 32),
                    }],
                    route_server_client: false,
                    holdtime: Some(90),
                    local_asn: 65001,
                    passive: true,
                    route_reflector: RouteReflectorConfig {
                        route_reflector_client: true,
                        route_reflector_cluster_id: Some(cluster_id),
                    },
                    multihop_ttl: Some(5),
                    ttl_security: None,
                    auth_password: Some("secret".to_string()),
                    connect_retry_time: Some(30),
                    families: FnvHashMap::default(),
                    send_max: FnvHashMap::default(),
                    graceful_restart: None,
                    llgr: None,
                },
            );
        }

        let h = accept_connection(&global, &tables, server, crate::fsm::Role::Passive).await;
        assert!(h.is_some());

        let g = global.read().await;
        let peer = g.peers.get(&remote_addr).unwrap();
        assert_eq!(peer.config.expected_remote_asn, 65002);
        assert_eq!(peer.config.local_asn, 65001);
        assert!(peer.config.passive);
        assert!(peer.config.route_reflector.route_reflector_client);
        assert_eq!(
            peer.config.route_reflector.route_reflector_cluster_id,
            Some(cluster_id)
        );
        assert_eq!(peer.config.multihop_ttl, Some(5));
        assert_eq!(peer.config.password, Some("secret".to_string()));
        assert_eq!(peer.config.holdtime, 90);
        assert_eq!(peer.config.connect_retry_time, 30);
        assert!(peer.config.delete_on_disconnected);
    }

    // --- PeerGroup gRPC round-trip tests ---

    fn make_full_api_peer_group(name: &str) -> api::PeerGroup {
        api::PeerGroup {
            conf: Some(api::PeerGroupConf {
                peer_group_name: name.to_string(),
                peer_asn: 65002,
                local_asn: 65001,
                auth_password: "secret".to_string(),
                ..Default::default()
            }),
            timers: Some(api::Timers {
                config: Some(api::TimersConfig {
                    hold_time: 90,
                    connect_retry: 30,
                    ..Default::default()
                }),
                ..Default::default()
            }),
            route_server: Some(api::RouteServer {
                route_server_client: false,
                ..Default::default()
            }),
            transport: Some(api::Transport {
                passive_mode: true,
                ..Default::default()
            }),
            route_reflector: Some(api::RouteReflector {
                route_reflector_client: true,
                route_reflector_cluster_id: "1.2.3.4".to_string(),
            }),
            ebgp_multihop: Some(api::EbgpMultihop {
                enabled: true,
                multihop_ttl: 5,
            }),
            ..Default::default()
        }
    }

    #[tokio::test]
    async fn peer_group_grpc_roundtrip_all_fields() {
        let svc = make_grpc_service();
        let pg = make_full_api_peer_group("grp");
        svc.add_peer_group(tonic::Request::new(api::AddPeerGroupRequest {
            peer_group: Some(pg),
        }))
        .await
        .unwrap();

        let (tx, mut rx) = tokio::sync::mpsc::channel(8);
        svc.list_peer_group(tonic::Request::new(api::ListPeerGroupRequest {
            peer_group_name: "grp".to_string(),
        }))
        .await
        .unwrap()
        .into_inner()
        .for_each(|r| {
            let tx = tx.clone();
            async move {
                let _ = tx.send(r.unwrap().peer_group.unwrap()).await;
            }
        })
        .await;

        let got = rx.recv().await.unwrap();
        let conf = got.conf.as_ref().unwrap();
        assert_eq!(conf.peer_asn, 65002);
        assert_eq!(conf.local_asn, 65001);
        assert_eq!(conf.auth_password, "secret");
        let tc = got.timers.as_ref().unwrap().config.as_ref().unwrap();
        assert_eq!(tc.hold_time, 90);
        assert_eq!(tc.connect_retry, 30);
        assert!(got.transport.as_ref().unwrap().passive_mode);
        let rr = got.route_reflector.as_ref().unwrap();
        assert!(rr.route_reflector_client);
        assert_eq!(rr.route_reflector_cluster_id, "1.2.3.4");
        let mh = got.ebgp_multihop.as_ref().unwrap();
        assert!(mh.enabled);
        assert_eq!(mh.multihop_ttl, 5);
    }

    #[tokio::test]
    async fn peer_group_grpc_update_all_fields() {
        let svc = make_grpc_service();

        // Add with initial values.
        svc.add_peer_group(tonic::Request::new(api::AddPeerGroupRequest {
            peer_group: Some(make_full_api_peer_group("grp")),
        }))
        .await
        .unwrap();

        // Update with new values.
        let updated = api::PeerGroup {
            conf: Some(api::PeerGroupConf {
                peer_group_name: "grp".to_string(),
                peer_asn: 65003,
                local_asn: 65004,
                auth_password: "new-secret".to_string(),
                ..Default::default()
            }),
            timers: Some(api::Timers {
                config: Some(api::TimersConfig {
                    hold_time: 120,
                    connect_retry: 60,
                    ..Default::default()
                }),
                ..Default::default()
            }),
            transport: Some(api::Transport {
                passive_mode: false,
                ..Default::default()
            }),
            ebgp_multihop: Some(api::EbgpMultihop {
                enabled: true,
                multihop_ttl: 10,
            }),
            ..Default::default()
        };
        svc.update_peer_group(tonic::Request::new(api::UpdatePeerGroupRequest {
            peer_group: Some(updated),
            ..Default::default()
        }))
        .await
        .unwrap();

        let (tx, mut rx) = tokio::sync::mpsc::channel(8);
        svc.list_peer_group(tonic::Request::new(api::ListPeerGroupRequest {
            peer_group_name: "grp".to_string(),
        }))
        .await
        .unwrap()
        .into_inner()
        .for_each(|r| {
            let tx = tx.clone();
            async move {
                let _ = tx.send(r.unwrap().peer_group.unwrap()).await;
            }
        })
        .await;

        let got = rx.recv().await.unwrap();
        let conf = got.conf.as_ref().unwrap();
        assert_eq!(conf.peer_asn, 65003);
        assert_eq!(conf.local_asn, 65004);
        assert_eq!(conf.auth_password, "new-secret");
        let tc = got.timers.as_ref().unwrap().config.as_ref().unwrap();
        assert_eq!(tc.hold_time, 120);
        assert_eq!(tc.connect_retry, 60);
        assert!(
            !got.transport
                .as_ref()
                .map(|t| t.passive_mode)
                .unwrap_or(false)
        );
        let mh = got.ebgp_multihop.as_ref().unwrap();
        assert_eq!(mh.multihop_ttl, 10);
    }

    // --- PeerGroup config parsing tests ---

    fn make_config_peer_group() -> config::PeerGroup {
        config::PeerGroup {
            config: Some(config::PeerGroupConfig {
                peer_group_name: Some("test-grp".to_string()),
                peer_as: Some(65002),
                local_as: Some(65001),
                auth_password: Some("test-secret".to_string()),
                ..Default::default()
            }),
            timers: Some(config::Timers {
                config: Some(config::TimersConfig {
                    hold_time: Some(90.0),
                    connect_retry: Some(30.0),
                    ..Default::default()
                }),
                ..Default::default()
            }),
            transport: Some(config::Transport {
                config: Some(config::TransportConfig {
                    passive_mode: Some(true),
                    ..Default::default()
                }),
                ..Default::default()
            }),
            route_reflector: Some(config::RouteReflector {
                config: Some(config::RouteReflectorConfig {
                    route_reflector_client: Some(true),
                    route_reflector_cluster_id: Some("1.2.3.4".to_string()),
                }),
                ..Default::default()
            }),
            ebgp_multihop: Some(config::EbgpMultihop {
                config: Some(config::EbgpMultihopConfig {
                    enabled: Some(true),
                    multihop_ttl: Some(5),
                }),
                ..Default::default()
            }),
            route_server: Some(config::RouteServer {
                config: Some(config::RouteServerConfig {
                    route_server_client: Some(false),
                    ..Default::default()
                }),
                ..Default::default()
            }),
            ..Default::default()
        }
    }

    #[test]
    fn peer_group_config_parses_all_fields() {
        let pg = PeerGroup::from(&make_config_peer_group());
        assert_eq!(pg.as_number, 65002);
        assert_eq!(pg.local_asn, 65001);
        assert_eq!(pg.auth_password, Some("test-secret".to_string()));
        assert_eq!(pg.holdtime, Some(90));
        assert_eq!(pg.connect_retry_time, Some(30));
        assert!(pg.passive);
        assert!(pg.route_reflector.route_reflector_client);
        assert_eq!(
            pg.route_reflector.route_reflector_cluster_id,
            Some("1.2.3.4".parse().unwrap())
        );
        assert_eq!(pg.multihop_ttl, Some(5));
    }

    #[test]
    fn peer_group_config_empty_password_becomes_none() {
        let cfg_pg = config::PeerGroup {
            config: Some(config::PeerGroupConfig {
                peer_group_name: Some("g".to_string()),
                auth_password: Some(String::new()),
                ..Default::default()
            }),
            ..Default::default()
        };
        let pg = PeerGroup::from(&cfg_pg);
        assert!(pg.auth_password.is_none());
    }

    #[test]
    fn peer_group_config_multihop_disabled_yields_none() {
        let cfg_pg = config::PeerGroup {
            config: Some(config::PeerGroupConfig {
                peer_group_name: Some("g".to_string()),
                ..Default::default()
            }),
            ebgp_multihop: Some(config::EbgpMultihop {
                config: Some(config::EbgpMultihopConfig {
                    enabled: Some(false),
                    multihop_ttl: Some(5),
                }),
                ..Default::default()
            }),
            ..Default::default()
        };
        let pg = PeerGroup::from(&cfg_pg);
        assert!(pg.multihop_ttl.is_none());
    }

    // --- PeerGroup families tests ---

    fn make_api_peer_group_with_families(name: &str) -> api::PeerGroup {
        api::PeerGroup {
            conf: Some(api::PeerGroupConf {
                peer_group_name: name.to_string(),
                peer_asn: 65002,
                ..Default::default()
            }),
            afi_safis: vec![
                api::AfiSafi {
                    config: Some(api::AfiSafiConfig {
                        family: Some(api::Family {
                            afi: api::family::Afi::Ip as i32,
                            safi: api::family::Safi::Unicast as i32,
                        }),
                        ..Default::default()
                    }),
                    ..Default::default()
                },
                api::AfiSafi {
                    config: Some(api::AfiSafiConfig {
                        family: Some(api::Family {
                            afi: api::family::Afi::Ip6 as i32,
                            safi: api::family::Safi::Unicast as i32,
                        }),
                        ..Default::default()
                    }),
                    ..Default::default()
                },
            ],
            ..Default::default()
        }
    }

    #[tokio::test]
    async fn peer_group_grpc_families_roundtrip() {
        let svc = make_grpc_service();
        svc.add_peer_group(tonic::Request::new(api::AddPeerGroupRequest {
            peer_group: Some(make_api_peer_group_with_families("grp")),
        }))
        .await
        .unwrap();

        let (tx, mut rx) = tokio::sync::mpsc::channel(8);
        svc.list_peer_group(tonic::Request::new(api::ListPeerGroupRequest {
            peer_group_name: "grp".to_string(),
        }))
        .await
        .unwrap()
        .into_inner()
        .for_each(|r| {
            let tx = tx.clone();
            async move {
                let _ = tx.send(r.unwrap().peer_group.unwrap()).await;
            }
        })
        .await;

        let got = rx.recv().await.unwrap();
        assert_eq!(got.afi_safis.len(), 2);
        let afis: Vec<i32> = got
            .afi_safis
            .iter()
            .map(|a| a.config.as_ref().unwrap().family.as_ref().unwrap().afi)
            .collect();
        assert!(afis.contains(&(api::family::Afi::Ip as i32)));
        assert!(afis.contains(&(api::family::Afi::Ip6 as i32)));
    }

    #[test]
    fn peer_group_config_families_parsed() {
        let cfg_pg = config::PeerGroup {
            config: Some(config::PeerGroupConfig {
                peer_group_name: Some("g".to_string()),
                ..Default::default()
            }),
            afi_safis: Some(vec![
                config::AfiSafi {
                    config: Some(config::AfiSafiConfig {
                        afi_safi_name: Some(config::AfiSafiType::Ipv4Unicast),
                        ..Default::default()
                    }),
                    ..Default::default()
                },
                config::AfiSafi {
                    config: Some(config::AfiSafiConfig {
                        afi_safi_name: Some(config::AfiSafiType::Ipv6Unicast),
                        ..Default::default()
                    }),
                    ..Default::default()
                },
            ]),
            ..Default::default()
        };
        let pg = PeerGroup::from(&cfg_pg);
        assert_eq!(pg.families.len(), 2);
        assert!(pg.families.contains_key(&Family::IPV4));
        assert!(pg.families.contains_key(&Family::IPV6));
        assert!(pg.send_max.is_empty());
    }

    #[test]
    fn peer_group_config_addpath_send_max_parsed() {
        let cfg_pg = config::PeerGroup {
            config: Some(config::PeerGroupConfig {
                peer_group_name: Some("g".to_string()),
                ..Default::default()
            }),
            afi_safis: Some(vec![config::AfiSafi {
                config: Some(config::AfiSafiConfig {
                    afi_safi_name: Some(config::AfiSafiType::Ipv4Unicast),
                    ..Default::default()
                }),
                add_paths: Some(config::AddPaths {
                    config: Some(config::AddPathsConfig {
                        receive: Some(true),
                        send_max: Some(4),
                    }),
                    ..Default::default()
                }),
                ..Default::default()
            }]),
            ..Default::default()
        };
        let pg = PeerGroup::from(&cfg_pg);
        assert_eq!(pg.families.len(), 1);
        // mode: bit0=RX(1), bit1=TX(1) -> 3
        assert_eq!(*pg.families.get(&Family::IPV4).unwrap(), 3u8);
        assert_eq!(*pg.send_max.get(&Family::IPV4).unwrap(), 4);
    }

    // --- PeerGroup graceful_restart tests ---

    #[test]
    fn peer_group_config_gr_parsed() {
        let cfg_pg = config::PeerGroup {
            config: Some(config::PeerGroupConfig {
                peer_group_name: Some("g".to_string()),
                ..Default::default()
            }),
            afi_safis: Some(vec![config::AfiSafi {
                config: Some(config::AfiSafiConfig {
                    afi_safi_name: Some(config::AfiSafiType::Ipv4Unicast),
                    ..Default::default()
                }),
                mp_graceful_restart: Some(config::MpGracefulRestart {
                    config: Some(config::MpGracefulRestartConfig {
                        enabled: Some(true),
                    }),
                    ..Default::default()
                }),
                ..Default::default()
            }]),
            graceful_restart: Some(config::GracefulRestart {
                config: Some(config::GracefulRestartConfig {
                    enabled: Some(true),
                    restart_time: Some(90),
                    notification_enabled: Some(true),
                    ..Default::default()
                }),
                ..Default::default()
            }),
            ..Default::default()
        };
        let pg = PeerGroup::from(&cfg_pg);
        let gr = pg.graceful_restart.as_ref().expect("GR should be Some");
        assert_eq!(gr.restart_time, 90);
        assert!(gr.notification_enabled);
        assert_eq!(gr.families, vec![Family::IPV4]);
    }

    #[test]
    fn peer_group_config_gr_disabled_yields_none() {
        let cfg_pg = config::PeerGroup {
            config: Some(config::PeerGroupConfig {
                peer_group_name: Some("g".to_string()),
                ..Default::default()
            }),
            graceful_restart: Some(config::GracefulRestart {
                config: Some(config::GracefulRestartConfig {
                    enabled: Some(false),
                    ..Default::default()
                }),
                ..Default::default()
            }),
            ..Default::default()
        };
        let pg = PeerGroup::from(&cfg_pg);
        assert!(pg.graceful_restart.is_none());
    }

    #[test]
    fn peer_group_config_gr_no_families_yields_none() {
        // GR enabled but no afi-safi has mp-graceful-restart -> None
        let cfg_pg = config::PeerGroup {
            config: Some(config::PeerGroupConfig {
                peer_group_name: Some("g".to_string()),
                ..Default::default()
            }),
            afi_safis: Some(vec![config::AfiSafi {
                config: Some(config::AfiSafiConfig {
                    afi_safi_name: Some(config::AfiSafiType::Ipv4Unicast),
                    ..Default::default()
                }),
                ..Default::default()
            }]),
            graceful_restart: Some(config::GracefulRestart {
                config: Some(config::GracefulRestartConfig {
                    enabled: Some(true),
                    ..Default::default()
                }),
                ..Default::default()
            }),
            ..Default::default()
        };
        let pg = PeerGroup::from(&cfg_pg);
        assert!(pg.graceful_restart.is_none());
    }

    #[tokio::test]
    async fn peer_group_grpc_gr_roundtrip() {
        let svc = make_grpc_service();
        svc.add_peer_group(tonic::Request::new(api::AddPeerGroupRequest {
            peer_group: Some(api::PeerGroup {
                conf: Some(api::PeerGroupConf {
                    peer_group_name: "gr-grp".to_string(),
                    ..Default::default()
                }),
                graceful_restart: Some(api::GracefulRestart {
                    enabled: true,
                    restart_time: 150,
                    notification_enabled: true,
                    ..Default::default()
                }),
                afi_safis: vec![api::AfiSafi {
                    config: Some(api::AfiSafiConfig {
                        family: Some(api::Family {
                            afi: api::family::Afi::Ip as i32,
                            safi: api::family::Safi::Unicast as i32,
                        }),
                        ..Default::default()
                    }),
                    mp_graceful_restart: Some(api::MpGracefulRestart {
                        config: Some(api::MpGracefulRestartConfig { enabled: true }),
                        ..Default::default()
                    }),
                    ..Default::default()
                }],
                ..Default::default()
            }),
        }))
        .await
        .unwrap();

        let (tx, mut rx) = tokio::sync::mpsc::channel(8);
        svc.list_peer_group(tonic::Request::new(api::ListPeerGroupRequest {
            peer_group_name: "gr-grp".to_string(),
        }))
        .await
        .unwrap()
        .into_inner()
        .for_each(|r| {
            let tx = tx.clone();
            async move {
                let _ = tx.send(r.unwrap().peer_group.unwrap()).await;
            }
        })
        .await;

        let got = rx.recv().await.unwrap();
        let gr = got.graceful_restart.as_ref().expect("GR should be Some");
        assert!(gr.enabled);
        assert_eq!(gr.restart_time, 150);
        assert!(gr.notification_enabled);
        // mp_graceful_restart should be reflected in afi_safis
        assert_eq!(got.afi_safis.len(), 1);
        assert!(
            got.afi_safis[0]
                .mp_graceful_restart
                .as_ref()
                .and_then(|m| m.config.as_ref())
                .is_some_and(|c| c.enabled)
        );
    }

    #[tokio::test]
    async fn dynamic_peer_inherits_gr_from_group() {
        let global = make_global();
        let tables = make_tables();
        let (client, server) = loopback_pair().await;
        let remote_addr = client.local_addr().unwrap().ip();

        let mut families = FnvHashMap::default();
        families.insert(Family::IPV4, 0u8);

        {
            let mut g = global.write().await;
            g.peer_group.insert(
                "gr-group".to_string(),
                PeerGroup {
                    local_address: None,
                    as_number: 65002,
                    dynamic_peers: vec![DynamicPeer {
                        prefix: packet::IpNet::new(remote_addr, 32),
                    }],
                    route_server_client: false,
                    holdtime: None,
                    local_asn: 0,
                    passive: false,
                    route_reflector: RouteReflectorConfig::default(),
                    multihop_ttl: None,
                    ttl_security: None,
                    auth_password: None,
                    connect_retry_time: None,
                    families,
                    send_max: FnvHashMap::default(),
                    graceful_restart: Some(GrPeerConfig {
                        restart_time: 120,
                        notification_enabled: false,
                        families: vec![Family::IPV4],
                    }),
                    llgr: None,
                },
            );
        }

        let h = accept_connection(&global, &tables, server, crate::fsm::Role::Passive).await;
        assert!(h.is_some());

        let g = global.read().await;
        let peer = g.peers.get(&remote_addr).unwrap();
        let gr = peer
            .config
            .graceful_restart
            .as_ref()
            .expect("GR should be inherited");
        assert_eq!(gr.restart_time, 120);
        assert_eq!(gr.families, vec![Family::IPV4]);
        // GR capability should appear in local_cap
        let has_gr_cap = peer
            .config
            .local_cap
            .iter()
            .any(|c| matches!(c, packet::Capability::GracefulRestart { .. }));
        assert!(has_gr_cap);
    }

    // --- PeerGroup ttl_security tests ---

    #[tokio::test]
    async fn peer_group_grpc_ttl_security_roundtrip() {
        let svc = make_grpc_service();
        svc.add_peer_group(tonic::Request::new(api::AddPeerGroupRequest {
            peer_group: Some(api::PeerGroup {
                conf: Some(api::PeerGroupConf {
                    peer_group_name: "ts-grp".to_string(),
                    ..Default::default()
                }),
                ttl_security: Some(api::TtlSecurity {
                    enabled: true,
                    ttl_min: 200,
                }),
                ..Default::default()
            }),
        }))
        .await
        .unwrap();

        let (tx, mut rx) = tokio::sync::mpsc::channel(8);
        svc.list_peer_group(tonic::Request::new(api::ListPeerGroupRequest {
            peer_group_name: "ts-grp".to_string(),
        }))
        .await
        .unwrap()
        .into_inner()
        .for_each(|r| {
            let tx = tx.clone();
            async move {
                let _ = tx.send(r.unwrap().peer_group.unwrap()).await;
            }
        })
        .await;

        let got = rx.recv().await.unwrap();
        let ts = got
            .ttl_security
            .as_ref()
            .expect("ttl_security should be Some");
        assert!(ts.enabled);
        assert_eq!(ts.ttl_min, 200);
    }

    #[tokio::test]
    async fn peer_group_grpc_ttl_security_default_min() {
        // ttl_min == 0 with enabled=true should default to 255.
        let svc = make_grpc_service();
        svc.add_peer_group(tonic::Request::new(api::AddPeerGroupRequest {
            peer_group: Some(api::PeerGroup {
                conf: Some(api::PeerGroupConf {
                    peer_group_name: "ts-default".to_string(),
                    ..Default::default()
                }),
                ttl_security: Some(api::TtlSecurity {
                    enabled: true,
                    ttl_min: 0,
                }),
                ..Default::default()
            }),
        }))
        .await
        .unwrap();

        let (tx, mut rx) = tokio::sync::mpsc::channel(8);
        svc.list_peer_group(tonic::Request::new(api::ListPeerGroupRequest {
            peer_group_name: "ts-default".to_string(),
        }))
        .await
        .unwrap()
        .into_inner()
        .for_each(|r| {
            let tx = tx.clone();
            async move {
                let _ = tx.send(r.unwrap().peer_group.unwrap()).await;
            }
        })
        .await;

        let got = rx.recv().await.unwrap();
        let ts = got
            .ttl_security
            .as_ref()
            .expect("ttl_security should be Some");
        assert!(ts.enabled);
        assert_eq!(ts.ttl_min, 255);
    }

    #[test]
    fn peer_group_config_ttl_security_parsed() {
        let cfg_pg = config::PeerGroup {
            config: Some(config::PeerGroupConfig {
                peer_group_name: Some("g".to_string()),
                ..Default::default()
            }),
            ttl_security: Some(config::TtlSecurity {
                config: Some(config::TtlSecurityConfig {
                    enabled: Some(true),
                    ttl_min: Some(200),
                }),
                ..Default::default()
            }),
            ..Default::default()
        };
        let pg = PeerGroup::from(&cfg_pg);
        assert_eq!(pg.ttl_security, Some(200u8));
    }

    #[test]
    fn peer_group_config_ttl_security_default_min() {
        let cfg_pg = config::PeerGroup {
            config: Some(config::PeerGroupConfig {
                peer_group_name: Some("g".to_string()),
                ..Default::default()
            }),
            ttl_security: Some(config::TtlSecurity {
                config: Some(config::TtlSecurityConfig {
                    enabled: Some(true),
                    ttl_min: None,
                }),
                ..Default::default()
            }),
            ..Default::default()
        };
        let pg = PeerGroup::from(&cfg_pg);
        assert_eq!(pg.ttl_security, Some(255u8));
    }

    // --- PeerParams::apply_peer_group tests ---

    fn make_pg_for_apply() -> PeerGroup {
        PeerGroup::from(&make_config_peer_group())
    }

    fn make_minimal_neighbor_config(addr: &str) -> config::Neighbor {
        config::Neighbor {
            config: Some(config::NeighborConfig {
                neighbor_address: Some(addr.parse().unwrap()),
                peer_as: Some(0),
                peer_group: Some("test-grp".to_string()),
                ..Default::default()
            }),
            ..Default::default()
        }
    }

    #[test]
    fn apply_peer_group_fills_password() {
        let n = make_minimal_neighbor_config("10.0.0.1");
        let mut params = PeerParams::try_from(&n).unwrap();
        assert!(params.password.is_none());
        params.apply_peer_group(&make_pg_for_apply());
        assert_eq!(params.password, Some("test-secret".to_string()));
    }

    #[test]
    fn apply_peer_group_does_not_override_existing_password() {
        let mut n = make_minimal_neighbor_config("10.0.0.1");
        n.config.as_mut().unwrap().auth_password = Some("peer-secret".to_string());
        let mut params = PeerParams::try_from(&n).unwrap();
        params.apply_peer_group(&make_pg_for_apply());
        assert_eq!(params.password, Some("peer-secret".to_string()));
    }

    #[test]
    fn apply_peer_group_fills_holdtime() {
        let n = make_minimal_neighbor_config("10.0.0.1");
        let mut params = PeerParams::try_from(&n).unwrap();
        assert_eq!(params.holdtime, PeerParams::DEFAULT_HOLD_TIME);
        params.apply_peer_group(&make_pg_for_apply());
        assert_eq!(params.holdtime, 90);
    }

    #[test]
    fn config_hold_time_zero_is_kept() {
        // RFC 4271 §4.4: an explicit hold-time 0 disables the timers; it must
        // not be silently replaced by the default (GoBGP keeps it too).
        let mut n = make_minimal_neighbor_config("10.0.0.1");
        n.timers = Some(config::generate::Timers {
            config: Some(config::generate::TimersConfig {
                hold_time: Some(0.0),
                ..Default::default()
            }),
            ..Default::default()
        });
        let mut params = PeerParams::try_from(&n).unwrap();
        assert_eq!(params.holdtime, 0);
        // Not treated as "unset" when a peer group is applied.
        params.apply_peer_group(&make_pg_for_apply());
        assert_eq!(params.holdtime, 0);
    }

    #[test]
    fn apply_peer_group_fills_as_number() {
        let n = make_minimal_neighbor_config("10.0.0.1");
        let mut params = PeerParams::try_from(&n).unwrap();
        assert_eq!(params.expected_remote_asn, 0);
        params.apply_peer_group(&make_pg_for_apply());
        assert_eq!(params.expected_remote_asn, 65002);
    }

    #[test]
    fn apply_peer_group_does_not_override_existing_as_number() {
        let mut n = make_minimal_neighbor_config("10.0.0.1");
        n.config.as_mut().unwrap().peer_as = Some(65100);
        let mut params = PeerParams::try_from(&n).unwrap();
        params.apply_peer_group(&make_pg_for_apply());
        assert_eq!(params.expected_remote_asn, 65100);
    }

    #[tokio::test]
    async fn dynamic_peer_inherits_ttl_security_from_group() {
        let global = make_global();
        let tables = make_tables();
        let (client, server) = loopback_pair().await;
        let remote_addr = client.local_addr().unwrap().ip();

        {
            let mut g = global.write().await;
            g.peer_group.insert(
                "ts-group".to_string(),
                PeerGroup {
                    local_address: None,
                    as_number: 65002,
                    dynamic_peers: vec![DynamicPeer {
                        prefix: packet::IpNet::new(remote_addr, 32),
                    }],
                    route_server_client: false,
                    holdtime: None,
                    local_asn: 0,
                    passive: false,
                    route_reflector: RouteReflectorConfig::default(),
                    multihop_ttl: None,
                    ttl_security: Some(200),
                    auth_password: None,
                    connect_retry_time: None,
                    families: FnvHashMap::default(),
                    send_max: FnvHashMap::default(),
                    graceful_restart: None,
                    llgr: None,
                },
            );
        }

        let h = accept_connection(&global, &tables, server, crate::fsm::Role::Passive).await;
        assert!(h.is_some());

        let g = global.read().await;
        let peer = g.peers.get(&remote_addr).unwrap();
        assert_eq!(peer.config.ttl_security, Some(200u8));
    }

    #[tokio::test]
    async fn dynamic_peer_inherits_families_from_group() {
        let global = make_global();
        let tables = make_tables();
        let (client, server) = loopback_pair().await;
        let remote_addr = client.local_addr().unwrap().ip();

        let mut families = FnvHashMap::default();
        families.insert(Family::IPV4, 0u8);
        families.insert(Family::IPV6, 0u8);

        {
            let mut g = global.write().await;
            g.peer_group.insert(
                "fam-group".to_string(),
                PeerGroup {
                    local_address: None,
                    as_number: 65002,
                    dynamic_peers: vec![DynamicPeer {
                        prefix: packet::IpNet::new(remote_addr, 32),
                    }],
                    route_server_client: false,
                    holdtime: None,
                    local_asn: 0,
                    passive: false,
                    route_reflector: RouteReflectorConfig::default(),
                    multihop_ttl: None,
                    ttl_security: None,
                    auth_password: None,
                    connect_retry_time: None,
                    families,
                    send_max: FnvHashMap::default(),
                    graceful_restart: None,
                    llgr: None,
                },
            );
        }

        let h = accept_connection(&global, &tables, server, crate::fsm::Role::Passive).await;
        assert!(h.is_some());

        let g = global.read().await;
        let peer = g.peers.get(&remote_addr).unwrap();
        // Inherited families should appear in local_cap as MultiProtocol capabilities.
        let mp_families: Vec<Family> = peer
            .config
            .local_cap
            .iter()
            .filter_map(|c| {
                if let packet::Capability::MultiProtocol(f) = c {
                    Some(*f)
                } else {
                    None
                }
            })
            .collect();
        assert!(mp_families.contains(&Family::IPV4));
        assert!(mp_families.contains(&Family::IPV6));
    }

    fn cease_notification() -> bgp::Message {
        bgp::Message::Notification(packet::Notification::CeaseConnectionCollision)
    }

    /// Helper: add a peer and return a passive PeerSession via accept_connection.
    async fn passive_connection(
        global: &GlobalHandle,
        tables: &TableHandle,
        remote_addr: IpAddr,
        server: TcpStream,
    ) -> PeerSession {
        {
            let mut g = global.write().await;
            g.add_peer(default_peer_params(remote_addr), None).unwrap();
        }
        accept_connection(global, tables, server, crate::fsm::Role::Passive)
            .await
            .unwrap()
    }

    /// Returns a PeerSession with the Passive FSM driven to Established and source set.
    async fn established_connection(
        global: &GlobalHandle,
        tables: &TableHandle,
        remote_addr: IpAddr,
        server: TcpStream,
    ) -> PeerSession {
        let mut conn = passive_connection(global, tables, remote_addr, server).await;
        {
            let open = bgp::Message::Open(bgp::Open {
                as_number: 65002,
                holdtime: HoldTime::new(90).unwrap(),
                router_id: u32::from(Ipv4Addr::new(10, 0, 0, 1)),
                capability: vec![bgp::Capability::FourOctetAsNumber(65002)],
            });
            let mut arb = conn.conn_arbiter.lock().unwrap();
            arb.process(
                crate::fsm::Role::Passive,
                crate::fsm::Input::Connected(false),
            );
            arb.process(
                crate::fsm::Role::Passive,
                crate::fsm::Input::MessageReceived(open),
            );
            arb.process(
                crate::fsm::Role::Passive,
                crate::fsm::Input::MessageReceived(bgp::Message::Keepalive),
            );
        }
        conn.source.insert(
            Family::IPV4,
            Arc::new(table::Source::new(
                remote_addr,
                IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)),
                65002,
                65001,
                Ipv4Addr::new(10, 0, 0, 1),
                PeerRole::Ebgp,
            )),
        );
        conn
    }

    /// Prepare a PeerSession for tests: open the IPv4 channel
    /// and insert an IPv4 pending bucket, matching what on_established would do.
    fn setup_ipv4_session(conn: &mut PeerSession) {
        conn.codec
            .set_family(Family::IPV4, bgp::FamilyState::default());
        conn.pending
            .insert(Family::IPV4, crate::peer_tx::PendingTx::new(false));
    }

    fn other_source() -> Arc<table::Source> {
        Arc::new(table::Source::new(
            IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
            IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)),
            65002,
            65001,
            Ipv4Addr::new(10, 0, 0, 2),
            PeerRole::Ebgp,
        ))
    }

    // ---- handle_prefix_update tests ----

    fn make_prefix_update_reach(
        nlri: &packet::Nlri,
        source: Arc<table::Source>,
    ) -> table::NlriChange {
        let best = table::Path {
            local_path_id: 1,
            source,
            nexthop: Some(bgp::Nexthop::V4(Ipv4Addr::new(1, 1, 1, 1))),
            attr: Arc::new(packet::PathAttributes::new(vec![
                packet::Attribute::new_with_value(packet::Attribute::ORIGIN, 0).unwrap(),
            ])),
        };
        table::NlriChange {
            family: Family::IPV4,
            net: nlri.clone(),
            dest_id: 1,
            best_changed: true,
            any_changed: true,
            replaced_path_id: None,
            current_paths: Arc::new(vec![best]),
        }
    }

    fn make_prefix_update_withdraw(nlri: &packet::Nlri) -> table::NlriChange {
        table::NlriChange {
            family: Family::IPV4,
            net: nlri.clone(),
            dest_id: 1,
            best_changed: true,
            any_changed: true,
            replaced_path_id: None,
            current_paths: Arc::new(vec![]),
        }
    }

    fn make_prefix_update_no_change(
        nlri: &packet::Nlri,
        source: Arc<table::Source>,
    ) -> table::NlriChange {
        let best = table::Path {
            local_path_id: 1,
            source,
            nexthop: Some(bgp::Nexthop::V4(Ipv4Addr::new(1, 1, 1, 1))),
            attr: Arc::new(packet::PathAttributes::default()),
        };
        table::NlriChange {
            family: Family::IPV4,
            net: nlri.clone(),
            dest_id: 1,
            best_changed: false,
            any_changed: false,
            replaced_path_id: None,
            current_paths: Arc::new(vec![best]),
        }
    }

    #[tokio::test]
    async fn handle_prefix_update_reach_tracked_in_export_map() {
        let global = make_global();
        let tables = make_tables();
        let (client, server) = loopback_pair().await;
        let remote_addr = client.local_addr().unwrap().ip();

        let mut conn = established_connection(&global, &tables, remote_addr, server).await;
        setup_ipv4_session(&mut conn);
        let nlri: packet::Nlri = "10.0.0.0/24".parse().unwrap();
        let update = make_prefix_update_reach(&nlri, other_source());

        conn.handle_prefix_update(Arc::new(update));

        // path_id=0 stored in export_map for non-Add-Path (dest_id=1 from make_prefix_update_reach)
        assert!(conn.export_map.was_sent(Family::IPV4, 1));
        assert!(conn.export_map.contains_path(Family::IPV4, 1, 0));
        assert!(!conn.pending[&Family::IPV4].is_empty());
    }

    #[tokio::test]
    async fn handle_prefix_update_noop_when_best_unchanged() {
        let global = make_global();
        let tables = make_tables();
        let (client, server) = loopback_pair().await;
        let remote_addr = client.local_addr().unwrap().ip();

        let mut conn = established_connection(&global, &tables, remote_addr, server).await;
        setup_ipv4_session(&mut conn);
        let nlri: packet::Nlri = "10.0.0.0/24".parse().unwrap();
        let update = make_prefix_update_no_change(&nlri, other_source());

        conn.handle_prefix_update(Arc::new(update));

        assert!(!conn.export_map.was_sent(Family::IPV4, 1));
        assert!(conn.pending[&Family::IPV4].is_empty());
    }

    #[tokio::test]
    async fn handle_prefix_update_withdraw_when_best_gone() {
        let global = make_global();
        let tables = make_tables();
        let (client, server) = loopback_pair().await;
        let remote_addr = client.local_addr().unwrap().ip();

        let mut conn = established_connection(&global, &tables, remote_addr, server).await;
        setup_ipv4_session(&mut conn);
        let nlri: packet::Nlri = "10.0.0.0/24".parse().unwrap();

        // Pre-mark as sent so the withdraw fires (dest_id=1 matches make_prefix_update_withdraw).
        conn.export_map.mark_sent(Family::IPV4, 1, 0);

        let update = make_prefix_update_withdraw(&nlri);
        conn.handle_prefix_update(Arc::new(update));

        assert!(!conn.export_map.was_sent(Family::IPV4, 1));
        assert!(!conn.pending[&Family::IPV4].is_empty());
    }

    #[tokio::test]
    async fn handle_prefix_update_spurious_withdraw_suppressed() {
        let global = make_global();
        let tables = make_tables();
        let (client, server) = loopback_pair().await;
        let remote_addr = client.local_addr().unwrap().ip();

        let mut conn = established_connection(&global, &tables, remote_addr, server).await;
        setup_ipv4_session(&mut conn);
        let nlri: packet::Nlri = "10.0.0.0/24".parse().unwrap();

        // Never advertised → spurious withdraw should be suppressed.
        let update = make_prefix_update_withdraw(&nlri);
        conn.handle_prefix_update(Arc::new(update));

        assert!(!conn.export_map.was_sent(Family::IPV4, 1));
        assert!(conn.pending[&Family::IPV4].is_empty());
    }

    // ---- do_route_refresh tests ----

    // Insert a route from other_source() into the IPv4 loc-RIB via the table.
    fn insert_ipv4_route(tables: &TableManager, nlri: &packet::Nlri) {
        let net = packet::PathNlri::new(nlri.clone());
        tables.insert_route(
            other_source(),
            Family::IPV4,
            net,
            Some(bgp::Nexthop::V4(Ipv4Addr::new(1, 1, 1, 1))),
            Arc::new(packet::PathAttributes::new(vec![
                packet::Attribute::new_with_value(packet::Attribute::ORIGIN, 0u32).unwrap(),
            ])),
            None,
            0u32,
        );
    }

    #[tokio::test]
    async fn do_route_refresh_preserves_was_sent_for_route_absent_from_rib() {
        // A route that was previously advertised but has since been removed from
        // the RIB is not returned by collect_loc_rib_paths_limited, so
        // process_nlri_change is never called for it during route_refresh.
        // Its ExportMap entry must remain intact (was_sent=true) so that the
        // pending NlriChange withdrawal queued when the route was deleted will
        // still generate a WITHDRAW when it is processed.
        let global = make_global();
        let tables = make_tables();
        let (client, server) = loopback_pair().await;
        let remote_addr = client.local_addr().unwrap().ip();

        let mut conn = established_connection(&global, &tables, remote_addr, server).await;
        setup_ipv4_session(&mut conn);

        // Simulate a route previously sent with a dest_id that has no RIB entry.
        // Any dest_id value works here since there is no real route in the table;
        // use u32::MAX to avoid colliding with real allocations (which start at 0).
        let phantom_dest_id: u32 = u32::MAX;
        conn.export_map.mark_sent(Family::IPV4, phantom_dest_id, 0);

        conn.do_route_refresh(Family::IPV4).await;

        // was_sent must still be true: the pending NlriChange withdrawal is
        // responsible for generating the WITHDRAW, not do_route_refresh itself.
        assert!(conn.export_map.was_sent(Family::IPV4, phantom_dest_id));
    }

    #[tokio::test]
    async fn do_route_refresh_does_not_withdraw_route_still_in_rib() {
        let global = make_global();
        let tables = make_tables();
        let (client, server) = loopback_pair().await;
        let remote_addr = client.local_addr().unwrap().ip();

        let mut conn = established_connection(&global, &tables, remote_addr, server).await;
        setup_ipv4_session(&mut conn);

        let nlri: packet::Nlri = "10.0.0.0/24".parse().unwrap();
        insert_ipv4_route(&tables, &nlri);
        // Get the real dest_id assigned by the RIB to pre-populate export_map correctly.
        let dest_id = tables
            .collect_loc_rib_paths_limited(Family::IPV4, 1)
            .into_iter()
            .next()
            .expect("route must exist in RIB after insert")
            .dest_id;
        conn.export_map.mark_sent(Family::IPV4, dest_id, 0);

        conn.do_route_refresh(Family::IPV4).await;

        // The route is still in the RIB: it must be re-advertised, not withdrawn.
        assert!(conn.export_map.was_sent(Family::IPV4, dest_id));
        assert!(!conn.pending[&Family::IPV4].is_empty());
    }

    fn reject_all_policy() -> Arc<table::PolicyAssignment> {
        Arc::new(table::PolicyAssignment {
            name: Arc::from("reject-all"),
            disposition: table::Disposition::Reject,
            policies: vec![],
            needs_rpki: false,
        })
    }

    #[tokio::test]
    async fn do_route_refresh_withdraws_filtered_route() {
        // A route that was previously sent but is now rejected by an updated
        // export policy must receive a WITHDRAW during do_route_refresh.
        // process_nlri_change sees was_sent=true and no valid path after policy
        // filter, so it calls sink.unreach() using update.net as the Nlri.
        let global = make_global();
        let tables = make_tables();
        let (client, server) = loopback_pair().await;
        let remote_addr = client.local_addr().unwrap().ip();

        let mut conn = established_connection(&global, &tables, remote_addr, server).await;
        setup_ipv4_session(&mut conn);

        let nlri: packet::Nlri = "10.0.0.0/24".parse().unwrap();
        insert_ipv4_route(&tables, &nlri);
        let dest_id = tables
            .collect_loc_rib_paths_limited(Family::IPV4, 1)
            .into_iter()
            .next()
            .expect("route must exist in RIB after insert")
            .dest_id;
        conn.export_map.mark_sent(Family::IPV4, dest_id, 0);

        // Simulate a policy change that now rejects all routes.
        tables.export_policy.store(Some(reject_all_policy()));

        conn.do_route_refresh(Family::IPV4).await;

        // Route was previously sent but is now filtered: must be withdrawn.
        assert!(!conn.export_map.was_sent(Family::IPV4, dest_id));
        assert!(!conn.pending[&Family::IPV4].is_empty());
    }

    #[tokio::test]
    async fn do_route_refresh_ignores_never_sent_filtered_route() {
        // A route in the RIB that was never sent (always filtered) must not
        // generate a WITHDRAW during do_route_refresh even when a reject policy
        // is active: process_nlri_change sees was_sent=false and takes no action.
        let global = make_global();
        let tables = make_tables();
        let (client, server) = loopback_pair().await;
        let remote_addr = client.local_addr().unwrap().ip();

        let mut conn = established_connection(&global, &tables, remote_addr, server).await;
        setup_ipv4_session(&mut conn);

        let nlri: packet::Nlri = "10.0.0.0/24".parse().unwrap();
        insert_ipv4_route(&tables, &nlri);
        // Do NOT call mark_sent: the route was always filtered, never advertised.

        tables.export_policy.store(Some(reject_all_policy()));

        conn.do_route_refresh(Family::IPV4).await;

        // Nothing was sent before, so nothing to withdraw.
        assert!(conn.pending[&Family::IPV4].is_empty());
    }

    #[tokio::test]
    async fn do_route_refresh_rtc_filter_withdraws_previously_sent_vpn_route() {
        // When a peer removes a VRF, the RTC filter is rebuilt with an empty RT
        // set that rejects all VPN routes.  A VPN route that was previously sent
        // must be explicitly withdrawn; without the fix, the RTC-filter continue
        // path would skip process_nlri_change and leave was_sent=true intact.
        let global = make_global();
        let tables = make_tables();
        let (client, server) = loopback_pair().await;
        let remote_addr = client.local_addr().unwrap().ip();

        let mut conn = established_connection(&global, &tables, remote_addr, server).await;

        // Set up VPN + RTC families, mirroring what on_established does for a
        // VPN peer that negotiated RTC.
        conn.codec
            .set_family(Family::IPV4_VPN, bgp::FamilyState::default());
        conn.codec
            .set_family(Family::RTC, bgp::FamilyState::default());
        conn.pending
            .insert(Family::IPV4_VPN, crate::peer_tx::PendingTx::new(false));

        // Drive rtc_state to Active (SessionEstablished then EorReceived).
        {
            let mut ctx = conn.context.lock().unwrap();
            ctx.rtc_state
                .process(crate::rtc::RtcInput::SessionEstablished {
                    negotiated_families: vec![Family::RTC, Family::IPV4_VPN],
                });
            ctx.rtc_state.process(crate::rtc::RtcInput::EorReceived);
        }

        // Insert a VPN route into the RIB.
        let vpn_nlri = packet::Nlri::VpnV4(packet::vpn::VpnV4Nlri {
            labels: packet::mpls::MplsLabelStack::new(vec![packet::mpls::MplsLabel::new(100)]),
            rd: packet::rd::RouteDistinguisher::TwoOctetAs {
                admin: 65001,
                assigned: 1,
            },
            prefix: bgp::Ipv4Net {
                addr: Ipv4Addr::new(10, 1, 0, 0),
                mask: 24,
            },
        });
        tables.insert_route(
            other_source(),
            Family::IPV4_VPN,
            packet::PathNlri::new(vpn_nlri),
            Some(bgp::Nexthop::V4(Ipv4Addr::new(1, 1, 1, 1))),
            Arc::new(packet::PathAttributes::new(vec![
                packet::Attribute::new_with_value(packet::Attribute::ORIGIN, 0u32).unwrap(),
            ])),
            None,
            0u32,
        );
        let dest_id = tables
            .collect_loc_rib_paths_limited(Family::IPV4_VPN, 1)
            .into_iter()
            .next()
            .expect("VPN route must exist in RIB after insert")
            .dest_id;

        // Mark the route as previously sent.
        conn.export_map.mark_sent(Family::IPV4_VPN, dest_id, 0);

        // No RTC paths in adj-in (peer removed all VRFs).  RtcFilter::from_paths(&[])
        // rejects every VPN route.  do_route_refresh must detect was_sent=true and
        // emit a WITHDRAW rather than silently leaving the stale route in the peer RIB.
        conn.do_route_refresh(Family::IPV4_VPN).await;

        assert!(
            !conn.export_map.was_sent(Family::IPV4_VPN, dest_id),
            "route must be marked withdrawn after RTC filter rejects it"
        );
        assert!(
            !conn.pending[&Family::IPV4_VPN].is_empty(),
            "pending must contain a WITHDRAW for the RTC-filtered VPN route"
        );
    }

    /// `apply_outputs` with `SessionDown(reason, Some(notif))` returns `Step::Terminate`
    /// with the notification field set. `SendMessage` outputs (non-notification BGP messages
    /// such as OPEN or KEEPALIVE) are still queued into `ctrl_msgs`.
    #[tokio::test]
    async fn apply_outputs_session_down_carries_notification() {
        let global = make_global();
        let tables = make_tables();
        let (client, server) = loopback_pair().await;
        let remote_addr = client.local_addr().unwrap().ip();

        let mut conn = passive_connection(&global, &tables, remote_addr, server).await;
        let cease = cease_notification();

        let outputs = vec![crate::fsm::PeerFsmOutput::Connection(
            crate::fsm::Role::Passive,
            crate::fsm::Output::SessionDown(
                crate::fsm::SessionDownReason::LocalNotification(cease.clone()),
                Some(cease),
            ),
        )];
        let dummy: SocketAddr = "127.0.0.1:179".parse().unwrap();
        let (step, effects) = conn.apply_outputs(outputs, dummy, dummy).await;

        assert!(effects.is_empty());
        let Step::Terminate { notification, .. } = step else {
            panic!("expected Terminate");
        };
        assert!(matches!(
            notification,
            Some(bgp::Message::Notification(
                packet::Notification::CeaseConnectionCollision
            ))
        ));
        let _ = tables;
    }

    /// End-to-end collision test: the loser is determined by real router-ID comparison
    /// inside `PeerFsm::check_collision`, not by hand-crafted outputs.
    /// ConnArbiter::process delivers the CEASE directly to the losing connection's
    /// close channel; no GlobalEffect/process_effects call is needed.
    ///
    /// make_global() sets local router_id = 1.0.0.1.
    /// Remote router_id = 10.0.0.1 (higher) → passive wins → active is the loser.
    #[tokio::test]
    async fn collision_loser_determined_by_router_id() {
        let global = make_global(); // local router_id = 1.0.0.1
        let tables = make_tables();
        let (client, server) = loopback_pair().await;
        let remote_addr = client.local_addr().unwrap().ip();

        passive_connection(&global, &tables, remote_addr, server).await;

        // Pre-install active_close_tx inside the arbiter.
        let (active_close_tx, mut active_close_rx) = tokio::sync::oneshot::channel::<CloseReason>();
        let conn_arbiter = {
            let g = global.read().await;
            Arc::clone(&g.peers[&remote_addr].context.lock().unwrap().conn_arbiter)
        };
        conn_arbiter.lock().unwrap().active_close_tx = Some(active_close_tx);

        // remote router_id 10.0.0.1 > local 1.0.0.1 → passive wins → active is loser
        let open_msg = bgp::Message::Open(bgp::Open {
            as_number: 65001,
            holdtime: HoldTime::new(90).unwrap(),
            router_id: u32::from(Ipv4Addr::new(10, 0, 0, 1)),
            capability: vec![bgp::Capability::FourOctetAsNumber(65001)],
        });

        {
            let mut arb = conn_arbiter.lock().unwrap();
            // Active → OpenConfirm
            arb.process(
                crate::fsm::Role::Active,
                crate::fsm::Input::Connected(false),
            );
            arb.process(
                crate::fsm::Role::Active,
                crate::fsm::Input::MessageReceived(open_msg.clone()),
            );
            // Passive → OpenConfirm → collision detected → CEASE sent directly to active_close_tx
            arb.process(
                crate::fsm::Role::Passive,
                crate::fsm::Input::Connected(false),
            );
            arb.process(
                crate::fsm::Role::Passive,
                crate::fsm::Input::MessageReceived(open_msg),
            );
        }

        let received = active_close_rx
            .try_recv()
            .expect("CEASE not delivered to active (loser)");
        assert!(matches!(
            received,
            CloseReason::SendMessage(bgp::Message::Notification(_))
        ));
        let _ = tables; // suppress unused warning
    }

    /// When the calling task's own connection loses the collision (out_role == role),
    /// ConnArbiter::process must return SessionDown in the outputs so the driver
    /// can terminate via apply_outputs rather than being stuck with a dead FSM slot.
    ///
    /// make_global() sets local router_id = 1.0.0.1.
    /// Remote router_id = 10.0.0.1 (higher) → passive wins → active is the loser.
    /// Here Active enters OpenConfirm second, so Active is the calling task.
    #[tokio::test]
    async fn collision_calling_task_loses_returns_session_down() {
        let global = make_global(); // local router_id = 1.0.0.1
        let tables = make_tables();
        let (client, server) = loopback_pair().await;
        let remote_addr = client.local_addr().unwrap().ip();

        passive_connection(&global, &tables, remote_addr, server).await;

        let conn_arbiter = {
            let g = global.read().await;
            Arc::clone(&g.peers[&remote_addr].context.lock().unwrap().conn_arbiter)
        };

        // remote router_id 10.0.0.1 > local 1.0.0.1 → passive wins → active is loser
        let open_msg = bgp::Message::Open(bgp::Open {
            as_number: 65001,
            holdtime: HoldTime::new(90).unwrap(),
            router_id: u32::from(Ipv4Addr::new(10, 0, 0, 1)),
            capability: vec![bgp::Capability::FourOctetAsNumber(65001)],
        });

        // Passive → OpenConfirm first (no collision yet)
        {
            let mut arb = conn_arbiter.lock().unwrap();
            arb.process(
                crate::fsm::Role::Passive,
                crate::fsm::Input::Connected(false),
            );
            arb.process(
                crate::fsm::Role::Passive,
                crate::fsm::Input::MessageReceived(open_msg.clone()),
            );
        }

        // Active → OpenConfirm second → collision, Active is the caller and the loser
        // SessionDown must appear in outputs (not in close_tx)
        let outputs = {
            let mut arb = conn_arbiter.lock().unwrap();
            arb.process(
                crate::fsm::Role::Active,
                crate::fsm::Input::Connected(false),
            );
            arb.process(
                crate::fsm::Role::Active,
                crate::fsm::Input::MessageReceived(open_msg),
            )
        };

        assert!(
            outputs.iter().any(|o| matches!(
                o,
                crate::fsm::PeerFsmOutput::Connection(
                    crate::fsm::Role::Active,
                    crate::fsm::Output::SessionDown(..)
                )
            )),
            "expected SessionDown in Active outputs when Active is the collision loser"
        );
        let _ = tables;
    }

    /// When the calling task's connection wins the collision, the CEASE is delivered
    /// to the losing connection's close channel (not returned in outputs).
    ///
    /// make_global() sets local router_id = 1.0.0.1.
    /// Remote router_id = 0.0.0.1 (lower) → active wins → passive is the loser.
    /// Active enters OpenConfirm second, so Active is the calling task.
    #[tokio::test]
    async fn collision_calling_task_wins_delivers_cease_to_close_tx() {
        let global = make_global(); // local router_id = 1.0.0.1
        let tables = make_tables();
        let (client, server) = loopback_pair().await;
        let remote_addr = client.local_addr().unwrap().ip();

        passive_connection(&global, &tables, remote_addr, server).await;

        let (passive_close_tx, mut passive_close_rx) =
            tokio::sync::oneshot::channel::<CloseReason>();
        let conn_arbiter = {
            let g = global.read().await;
            Arc::clone(&g.peers[&remote_addr].context.lock().unwrap().conn_arbiter)
        };
        conn_arbiter.lock().unwrap().passive_close_tx = Some(passive_close_tx);

        // remote router_id 0.0.0.1 < local 1.0.0.1 → active wins → passive is loser
        let open_msg = bgp::Message::Open(bgp::Open {
            as_number: 65001,
            holdtime: HoldTime::new(90).unwrap(),
            router_id: u32::from(Ipv4Addr::new(0, 0, 0, 1)),
            capability: vec![bgp::Capability::FourOctetAsNumber(65001)],
        });

        // Passive → OpenConfirm first (no collision yet)
        {
            let mut arb = conn_arbiter.lock().unwrap();
            arb.process(
                crate::fsm::Role::Passive,
                crate::fsm::Input::Connected(false),
            );
            arb.process(
                crate::fsm::Role::Passive,
                crate::fsm::Input::MessageReceived(open_msg.clone()),
            );
        }

        // Active → OpenConfirm second → collision, Active wins → CEASE to passive_close_tx
        {
            let mut arb = conn_arbiter.lock().unwrap();
            arb.process(
                crate::fsm::Role::Active,
                crate::fsm::Input::Connected(false),
            );
            arb.process(
                crate::fsm::Role::Active,
                crate::fsm::Input::MessageReceived(open_msg),
            );
        }

        let received = passive_close_rx
            .try_recv()
            .expect("CEASE not delivered to passive (loser)");
        assert!(matches!(
            received,
            CloseReason::SendMessage(bgp::Message::Notification(_))
        ));
        let _ = tables;
    }

    #[test]
    fn export_map_mark_and_check() {
        let mut m = ExportMap::default();
        assert!(!m.was_sent(Family::IPV4, 1));
        m.mark_sent(Family::IPV4, 1, 0);
        assert!(m.was_sent(Family::IPV4, 1));
    }

    #[test]
    fn export_map_never_sent_returns_false() {
        let _nlri: packet::Nlri = "192.168.1.0/24".parse().unwrap();
        let m = ExportMap::default();
        assert!(!m.was_sent(Family::IPV4, 1));
    }

    #[test]
    fn export_map_mark_withdrawn_clears() {
        let mut m = ExportMap::default();
        m.mark_sent(Family::IPV4, 1, 0);
        assert!(m.was_sent(Family::IPV4, 1));
        m.mark_withdrawn(Family::IPV4, 1, 0);
        assert!(!m.was_sent(Family::IPV4, 1));
    }

    #[test]
    fn export_map_multiple_families_independent() {
        let mut m = ExportMap::default();
        m.mark_sent(Family::IPV4, 1, 0);
        assert!(m.was_sent(Family::IPV4, 1));
        assert!(!m.was_sent(Family::IPV6, 1));
        m.mark_sent(Family::IPV6, 2, 0);
        assert!(m.was_sent(Family::IPV6, 2));
        assert!(!m.was_sent(Family::IPV4, 2));
    }

    fn make_context() -> Arc<std::sync::Mutex<PeerContext>> {
        use std::net::Ipv4Addr;
        let fsm = crate::fsm::PeerFsm::new(
            u32::from(Ipv4Addr::new(1, 0, 0, 1)),
            65001,
            vec![],
            90,
            0,
            FnvHashMap::default(),
        );
        let conn_arbiter = Arc::new(std::sync::Mutex::new(ConnArbiter::new(fsm)));
        Arc::new(std::sync::Mutex::new(PeerContext {
            conn_arbiter,
            active_connect_cancel_tx: None,
            active_connect_join_handle: None,
            gr_state: crate::gr::GrState::new(),
            gr_restart_timer: None,
            llgr_family_timers: FnvHashMap::default(),
            rtc_state: crate::rtc::RtcState::new(),
            rtc_eor_timer: None,
        }))
    }

    // ---- process_effects: StopActiveConnect ----

    #[tokio::test]
    async fn process_effects_stop_active_connect_clears_cancel_tx() {
        let global = make_global();
        let tables = make_tables();
        let remote_addr: IpAddr = "10.0.0.1".parse().unwrap();
        let context = make_context();

        let (tx, _rx) = tokio::sync::oneshot::channel::<()>();
        context.lock().unwrap().active_connect_cancel_tx = Some(tx);

        let mut session = PeerSession::new_for_test(remote_addr, context.clone(), tables);
        session
            .process_effects(vec![GlobalEffect::StopActiveConnect], &global)
            .await;

        assert!(context.lock().unwrap().active_connect_cancel_tx.is_none());
    }

    // ---- process_effects: GrSessionEstablished (helper side) ----

    #[tokio::test]
    async fn process_effects_gr_session_established_helper_enters_waiting_eor() {
        let global = make_global();
        let tables = make_tables();
        let remote_addr: IpAddr = "10.0.0.1".parse().unwrap();
        let context = make_context();

        // Drive GrState to Restarting (session drop with GR) so that the
        // subsequent SessionEstablished can transition it to WaitingEor.
        // SessionEstablished is a no-op from Idle.
        {
            let mut ctx = context.lock().unwrap();
            ctx.gr_state.process(crate::gr::GrInput::SessionDropped {
                gr: Some(crate::gr::GrParams {
                    families: vec![Family::IPV4],
                    restart_time: Duration::from_secs(90),
                }),
                llgr: None,
            });
        }

        let negotiated_gr = Some(NegotiatedGr {
            families: vec![Family::IPV4],
            restart_time: Duration::from_secs(90),
            notification_enabled: false,
        });

        let mut session = PeerSession::new_for_test(remote_addr, context.clone(), tables);
        session
            .process_effects(
                vec![GlobalEffect::GrSessionEstablished { negotiated_gr }],
                &global,
            )
            .await;

        let ctx = context.lock().unwrap();
        // GrState should now be in PeerReconnected (helper side, waiting for EOR).
        assert!(ctx.gr_state.is_peer_restarting());
    }

    // ---- process_effects: GrEorReceived (helper side) ----

    #[tokio::test]
    async fn process_effects_gr_eor_received_helper_clears_restarting() {
        let global = make_global();
        let tables = make_tables();
        let remote_addr: IpAddr = "10.0.0.1".parse().unwrap();
        let context = make_context();

        // Drive GrState through SessionDropped → SessionEstablished to reach PeerReconnected.
        {
            let mut ctx = context.lock().unwrap();
            ctx.gr_state.process(crate::gr::GrInput::SessionDropped {
                gr: Some(crate::gr::GrParams {
                    families: vec![Family::IPV4],
                    restart_time: Duration::from_secs(90),
                }),
                llgr: None,
            });
            ctx.gr_state
                .process(crate::gr::GrInput::SessionEstablished {
                    gr_families: vec![Family::IPV4],
                });
        }

        let mut session = PeerSession::new_for_test(remote_addr, context.clone(), tables);
        session
            .process_effects(
                vec![GlobalEffect::GrEorReceived {
                    family: Family::IPV4,
                }],
                &global,
            )
            .await;

        let ctx = context.lock().unwrap();
        // GrState is now Idle (EOR for only family received).
        assert!(!ctx.gr_state.is_peer_restarting());
    }

    // ---- families_to_drop_on_disconnect ----

    #[test]
    fn drop_on_disconnect_no_gr_drops_all_families() {
        let families = [Family::IPV4, Family::IPV6];
        let result = families_to_drop_on_disconnect(families.iter(), None, None);
        assert_eq!(result.len(), 2);
        assert!(result.contains(&Family::IPV4));
        assert!(result.contains(&Family::IPV6));
    }

    #[test]
    fn drop_on_disconnect_gr_for_all_drops_nothing() {
        let families = [Family::IPV4, Family::IPV6];
        let negotiated_gr = NegotiatedGr {
            families: vec![Family::IPV4, Family::IPV6],
            restart_time: Duration::from_secs(90),
            notification_enabled: false,
        };
        let result = families_to_drop_on_disconnect(families.iter(), Some(&negotiated_gr), None);
        assert!(result.is_empty());
    }

    #[test]
    fn drop_on_disconnect_gr_for_ipv4_only_drops_ipv6() {
        let families = [Family::IPV4, Family::IPV6];
        let negotiated_gr = NegotiatedGr {
            families: vec![Family::IPV4],
            restart_time: Duration::from_secs(90),
            notification_enabled: false,
        };
        let result = families_to_drop_on_disconnect(families.iter(), Some(&negotiated_gr), None);
        assert_eq!(result, vec![Family::IPV6]);
    }

    // ---- disconnect drops non-GR family routes in the routing table ----

    #[tokio::test]
    async fn disconnect_with_gr_drops_non_gr_family_routes() {
        use std::net::Ipv4Addr;
        let tables = make_tables();
        let remote_addr: IpAddr = "10.0.0.2".parse().unwrap();
        let local_addr: IpAddr = "127.0.0.1".parse().unwrap();

        let source = Arc::new(table::Source::new(
            remote_addr,
            local_addr,
            65002,
            65001,
            Ipv4Addr::new(10, 0, 0, 2),
            PeerRole::Ebgp,
        ));
        let ipv4_net: packet::Nlri = "10.1.0.0/24".parse().unwrap();
        let ipv6_net: packet::Nlri = "2001:db8::/32".parse().unwrap();
        let attrs = Arc::new(packet::PathAttributes::default());
        let nh4 = packet::bgp::Nexthop::V4(Ipv4Addr::new(10, 0, 0, 2));
        let nh6 =
            packet::bgp::Nexthop::V6(std::net::Ipv6Addr::new(0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 1));

        // Insert one IPv4 route and one IPv6 route for the peer.
        {
            let mut t = tables.shards[0].lock().unwrap();
            let _ = t.rtable.insert(
                source.clone(),
                Family::IPV4,
                ipv4_net,
                0,
                Some(nh4),
                attrs.clone(),
                None,
                false,
                false,
                None,
                0u32,
            );
            let _ = t.rtable.insert(
                source.clone(),
                Family::IPV6,
                ipv6_net,
                0,
                Some(nh6),
                attrs.clone(),
                None,
                false,
                false,
                None,
                0u32,
            );
        }

        // GR active for IPv4 only: IPv6 must be dropped immediately, IPv4 preserved.
        let negotiated_gr = NegotiatedGr {
            families: vec![Family::IPV4],
            restart_time: Duration::from_secs(90),
            notification_enabled: false,
        };
        let session_families = [Family::IPV4, Family::IPV6];
        let drop_families =
            families_to_drop_on_disconnect(session_families.iter(), Some(&negotiated_gr), None);
        tables.drop_families(remote_addr, &drop_families);

        let t = tables.shards[0].lock().unwrap();
        // IPv4 route (GR family) must still be in the table.
        assert_eq!(t.rtable.collect_loc_rib_paths(&Family::IPV4).len(), 1);
        // IPv6 route (non-GR family) must have been removed.
        assert!(t.rtable.collect_loc_rib_paths(&Family::IPV6).is_empty());
    }

    #[tokio::test]
    async fn disconnect_without_gr_drops_all_routes() {
        use std::net::Ipv4Addr;
        let tables = make_tables();
        let remote_addr: IpAddr = "10.0.0.3".parse().unwrap();
        let local_addr: IpAddr = "127.0.0.1".parse().unwrap();

        let source = Arc::new(table::Source::new(
            remote_addr,
            local_addr,
            65003,
            65001,
            Ipv4Addr::new(10, 0, 0, 3),
            PeerRole::Ebgp,
        ));
        let ipv4_net: packet::Nlri = "10.2.0.0/24".parse().unwrap();
        let attrs = Arc::new(packet::PathAttributes::default());
        let nh4 = packet::bgp::Nexthop::V4(Ipv4Addr::new(10, 0, 0, 3));

        {
            let mut t = tables.shards[0].lock().unwrap();
            t.rtable.insert(
                source,
                Family::IPV4,
                ipv4_net,
                0,
                Some(nh4),
                attrs,
                None,
                false,
                false,
                None,
                0u32,
            );
        }
        assert_eq!(
            tables.shards[0]
                .lock()
                .unwrap()
                .rtable
                .collect_loc_rib_paths(&Family::IPV4)
                .len(),
            1
        );

        // No GR: all families dropped.
        let session_families = [Family::IPV4];
        let drop_families = families_to_drop_on_disconnect(session_families.iter(), None, None);
        tables.drop_families(remote_addr, &drop_families);

        assert!(
            tables.shards[0]
                .lock()
                .unwrap()
                .rtable
                .collect_loc_rib_paths(&Family::IPV4)
                .is_empty()
        );
    }

    // ---- LLGR-only disconnect: routes preserved in RIB ----

    #[test]
    fn drop_on_disconnect_llgr_only_drops_nothing() {
        // LLGR-only (no GR): the LLGR family should be excluded from drop_families.
        let families = [Family::IPV4];
        let llgr = NegotiatedLlgr {
            families: vec![(Family::IPV4, Duration::from_secs(600))],
        };
        let result = families_to_drop_on_disconnect(families.iter(), None, Some(&llgr));
        assert!(result.is_empty());
    }

    #[test]
    fn drop_on_disconnect_llgr_for_ipv4_drops_ipv6() {
        // LLGR covers IPv4 but not IPv6: IPv6 must still be dropped immediately.
        let families = [Family::IPV4, Family::IPV6];
        let llgr = NegotiatedLlgr {
            families: vec![(Family::IPV4, Duration::from_secs(600))],
        };
        let result = families_to_drop_on_disconnect(families.iter(), None, Some(&llgr));
        assert_eq!(result, vec![Family::IPV6]);
    }

    #[test]
    fn drop_on_disconnect_gr_and_llgr_together_drops_nothing() {
        // GR covers IPv4, LLGR covers IPv6; nothing should be dropped immediately.
        let families = [Family::IPV4, Family::IPV6];
        let gr = NegotiatedGr {
            families: vec![Family::IPV4],
            restart_time: Duration::from_secs(90),
            notification_enabled: false,
        };
        let llgr = NegotiatedLlgr {
            families: vec![(Family::IPV6, Duration::from_secs(600))],
        };
        let result = families_to_drop_on_disconnect(families.iter(), Some(&gr), Some(&llgr));
        assert!(result.is_empty());
    }

    // After a session ends via EOF the FSM Connection slot must be cleared
    // so that the next connection is not rejected.
    #[tokio::test]
    async fn fsm_slot_cleared_after_eof() {
        let global = make_global();
        let tables = make_tables();
        let (client, server) = loopback_pair().await;
        let remote_addr = client.local_addr().unwrap().ip();

        {
            let mut g = global.write().await;
            g.add_peer(default_peer_params(remote_addr), None).unwrap();
        }

        let session = accept_connection(&global, &tables, server, crate::fsm::Role::Passive)
            .await
            .unwrap();

        // Spawn the session task.  The session sends BGP OPEN and waits for I/O.
        let (active_tx, _active_rx) = mpsc::unbounded_channel::<TcpStream>();
        let global_clone = Arc::clone(&global);
        let h = tokio::spawn(async move { session.run(global_clone, active_tx).await });

        // Drop the client-side socket → the server sees EOF → Input::Disconnected
        // is routed through the FSM, which clears the Connection slot.
        drop(client);
        h.await.unwrap();

        // After run() completes the passive FSM slot must be None.
        let g = global.read().await;
        let ctx = g.peers[&remote_addr].context.lock().unwrap();
        let arb = ctx.conn_arbiter.lock().unwrap();
        assert!(arb.fsm.connection(crate::fsm::Role::Passive).is_none());
    }

    // ---- Selection Deferral (Restarting Speaker, RFC 4724 section 4.1) ----

    fn make_selection_deferral(peers: &[(IpAddr, Vec<Family>)]) -> crate::gr::RestartingDeferral {
        let map: fnv::FnvHashMap<IpAddr, Vec<Family>> = peers.iter().cloned().collect();
        let (deferral, _) = crate::gr::RestartingDeferral::new(map, Some(Duration::from_secs(360)));
        deferral
    }

    #[tokio::test]
    async fn selection_deferral_peer_established_starts_timer() {
        let global = make_global();
        let tables = make_tables();
        let remote_addr: IpAddr = "10.0.0.1".parse().unwrap();
        let context = make_context();

        // Install a selection_deferral with this peer as the sole GR peer.
        global.write().await.selection_deferral = Some(make_selection_deferral(&[(
            remote_addr,
            vec![Family::IPV4],
        )]));

        let negotiated_gr = Some(NegotiatedGr {
            families: vec![Family::IPV4],
            restart_time: Duration::from_secs(90),
            notification_enabled: false,
        });
        let mut session = PeerSession::new_for_test(remote_addr, context, tables);
        session
            .process_effects(
                vec![GlobalEffect::GrSessionEstablished { negotiated_gr }],
                &global,
            )
            .await;

        let g = global.read().await;
        // Timer must have been started.
        assert!(g.selection_deferral_timer.is_some());
        // selection_deferral is still Some (waiting for EOR).
        assert!(g.selection_deferral.is_some());
    }

    #[tokio::test]
    async fn selection_deferral_eor_received_completes_deferral() {
        let global = make_global();
        let tables = make_tables();
        let remote_addr: IpAddr = "10.0.0.1".parse().unwrap();
        let context = make_context();

        // Install selection_deferral: one peer, one family.
        global.write().await.selection_deferral = Some(make_selection_deferral(&[(
            remote_addr,
            vec![Family::IPV4],
        )]));

        let negotiated_gr = Some(NegotiatedGr {
            families: vec![Family::IPV4],
            restart_time: Duration::from_secs(90),
            notification_enabled: false,
        });
        let mut session = PeerSession::new_for_test(remote_addr, context, tables);

        // Establish → starts timer and moves to Deferring.
        session
            .process_effects(
                vec![GlobalEffect::GrSessionEstablished { negotiated_gr }],
                &global,
            )
            .await;

        // EOR received → deferral completes.
        session
            .process_effects(
                vec![GlobalEffect::GrEorReceived {
                    family: Family::IPV4,
                }],
                &global,
            )
            .await;

        let g = global.read().await;
        // Deferral must be cleared after all EOR received.
        assert!(g.selection_deferral.is_none());
        assert!(g.selection_deferral_timer.is_none());
    }

    #[tokio::test]
    async fn selection_deferral_timer_expired_clears_deferral() {
        let global = make_global();
        let tables = make_tables();
        let remote_addr: IpAddr = "10.0.0.1".parse().unwrap();

        // Install selection_deferral in Deferring state by processing PeerEstablished.
        {
            let mut g = global.write().await;
            let mut deferral = make_selection_deferral(&[(remote_addr, vec![Family::IPV4])]);
            // Advance to Deferring by feeding PeerEstablished.
            deferral.process(crate::gr::RestartingInput::PeerEstablished(
                remote_addr,
                vec![Family::IPV4],
            ));
            g.selection_deferral = Some(deferral);
        }

        // Fire the timer directly.
        gr_selection_deferral_timer_expired(global.clone(), tables).await;

        let g = global.read().await;
        // Deferral must be cleared after timer expiry.
        assert!(g.selection_deferral.is_none());
    }

    #[tokio::test]
    async fn selection_deferral_unknown_peer_established_is_noop() {
        let global = make_global();
        let tables = make_tables();
        let remote_addr: IpAddr = "10.0.0.1".parse().unwrap();
        let unknown_addr: IpAddr = "10.0.0.99".parse().unwrap();
        let context = make_context();

        // Install selection_deferral with remote_addr, but session is from unknown_addr.
        global.write().await.selection_deferral = Some(make_selection_deferral(&[(
            remote_addr,
            vec![Family::IPV4],
        )]));

        let negotiated_gr = Some(NegotiatedGr {
            families: vec![Family::IPV4],
            restart_time: Duration::from_secs(90),
            notification_enabled: false,
        });
        let mut session = PeerSession::new_for_test(unknown_addr, context, tables);
        session
            .process_effects(
                vec![GlobalEffect::GrSessionEstablished { negotiated_gr }],
                &global,
            )
            .await;

        let g = global.read().await;
        // Unknown peer: timer must NOT be started, deferral still in AwaitingStart.
        assert!(g.selection_deferral_timer.is_none());
        assert!(g.selection_deferral.is_some());
    }

    // ---- RFC 8538 N-bit: negotiate_gr N-bit extraction ----

    async fn make_gr_cap(local_flags: u8, peer_flags: u8) -> Option<NegotiatedGr> {
        let tables = make_tables();
        let context = make_context();
        let mut session = PeerSession::new_for_test("10.0.0.1".parse().unwrap(), context, tables);
        session.local_cap = vec![packet::Capability::GracefulRestart {
            flags: local_flags,
            restart_time: 120,
            families: vec![(Family::IPV4, 0)],
        }];
        let remote_caps = vec![packet::Capability::GracefulRestart {
            flags: peer_flags,
            restart_time: 90,
            families: vec![(Family::IPV4, 0)],
        }];
        session.negotiate_gr(&remote_caps)
    }

    #[tokio::test]
    async fn negotiate_gr_both_n_bit_sets_notification_enabled() {
        let gr = make_gr_cap(0x4, 0x4).await.unwrap();
        assert!(gr.notification_enabled);
    }

    #[tokio::test]
    async fn negotiate_gr_only_local_n_bit_not_enabled() {
        let gr = make_gr_cap(0x4, 0x0).await.unwrap();
        assert!(!gr.notification_enabled);
    }

    #[tokio::test]
    async fn negotiate_gr_only_peer_n_bit_not_enabled() {
        let gr = make_gr_cap(0x0, 0x4).await.unwrap();
        assert!(!gr.notification_enabled);
    }

    #[tokio::test]
    async fn negotiate_gr_neither_n_bit_not_enabled() {
        let gr = make_gr_cap(0x0, 0x0).await.unwrap();
        assert!(!gr.notification_enabled);
    }

    // ---- negotiate_llgr ----

    fn make_session_with_llgr_cap(local_stale: u32) -> PeerSession {
        let tables = make_tables();
        let context = make_context();
        let mut session = PeerSession::new_for_test("10.0.0.1".parse().unwrap(), context, tables);
        session.local_cap = vec![packet::Capability::LongLivedGracefulRestart(vec![(
            Family::IPV4,
            0,
            local_stale,
        )])];
        session
    }

    #[tokio::test]
    async fn negotiate_llgr_succeeds_when_both_advertise() {
        let session = make_session_with_llgr_cap(600);
        let remote_caps = vec![packet::Capability::LongLivedGracefulRestart(vec![(
            Family::IPV4,
            0,
            300,
        )])];
        let llgr = session.negotiate_llgr(&remote_caps).unwrap();
        assert_eq!(llgr.families.len(), 1);
        assert_eq!(llgr.families[0].0, Family::IPV4);
        // Stale time comes from the peer's capability.
        assert_eq!(llgr.families[0].1, Duration::from_secs(300));
    }

    #[tokio::test]
    async fn negotiate_llgr_none_when_peer_does_not_advertise() {
        let session = make_session_with_llgr_cap(600);
        // Peer sends no LLGR capability.
        let remote_caps = vec![packet::Capability::RouteRefresh];
        assert!(session.negotiate_llgr(&remote_caps).is_none());
    }

    #[tokio::test]
    async fn negotiate_llgr_none_when_local_does_not_advertise() {
        let tables = make_tables();
        let context = make_context();
        let mut session = PeerSession::new_for_test("10.0.0.1".parse().unwrap(), context, tables);
        // No LLGR in local_cap.
        session.local_cap = vec![packet::Capability::RouteRefresh];
        let remote_caps = vec![packet::Capability::LongLivedGracefulRestart(vec![(
            Family::IPV4,
            0,
            300,
        )])];
        assert!(session.negotiate_llgr(&remote_caps).is_none());
    }

    #[tokio::test]
    async fn negotiate_llgr_empty_when_no_family_overlap() {
        let session = make_session_with_llgr_cap(600); // local: IPV4
        let remote_caps = vec![packet::Capability::LongLivedGracefulRestart(vec![(
            Family::IPV6,
            0,
            300,
        )])]; // peer: IPV6 only
        assert!(session.negotiate_llgr(&remote_caps).is_none());
    }

    #[tokio::test]
    async fn negotiate_llgr_falls_back_to_local_time_when_peer_sends_zero() {
        // Peer sends stale-time=0 (some implementations omit the value or send 0).
        // RFC 9494 says LLGR MUST NOT activate for that family, but we fall back to
        // our locally configured time so that helper mode still engages.
        let session = make_session_with_llgr_cap(300); // local: 300s
        let remote_caps = vec![packet::Capability::LongLivedGracefulRestart(vec![(
            Family::IPV4,
            0,
            0, // peer sends 0
        )])];
        let llgr = session.negotiate_llgr(&remote_caps).unwrap();
        assert_eq!(llgr.families.len(), 1);
        assert_eq!(llgr.families[0].0, Family::IPV4);
        assert_eq!(llgr.families[0].1, Duration::from_secs(300)); // fallback to local
    }

    #[tokio::test]
    async fn negotiate_llgr_none_when_both_sides_send_zero() {
        // If both local and peer stale-times are 0, LLGR should not activate.
        let session = make_session_with_llgr_cap(0); // local: 0s
        let remote_caps = vec![packet::Capability::LongLivedGracefulRestart(vec![(
            Family::IPV4,
            0,
            0,
        )])];
        assert!(session.negotiate_llgr(&remote_caps).is_none());
    }

    #[tokio::test]
    async fn build_local_cap_includes_llgr_when_configured() {
        let mut families = FnvHashMap::default();
        families.insert(Family::IPV4, 0u8);
        let llgr = LlgrPeerConfig {
            families: vec![(Family::IPV4, 600)],
        };
        let caps = PeerParams::build_local_cap(
            "10.0.0.1".parse().unwrap(),
            65001,
            &families,
            None,
            Some(&llgr),
        );
        let has_llgr = caps.iter().any(|c| {
            matches!(
                c,
                packet::Capability::LongLivedGracefulRestart(v)
                if v.iter().any(|(f, _, t)| *f == Family::IPV4 && *t == 600)
            )
        });
        assert!(has_llgr, "LLGR capability must be advertised");
    }

    #[tokio::test]
    async fn build_local_cap_no_llgr_when_not_configured() {
        let mut families = FnvHashMap::default();
        families.insert(Family::IPV4, 0u8);
        let caps =
            PeerParams::build_local_cap("10.0.0.1".parse().unwrap(), 65001, &families, None, None);
        let has_llgr = caps
            .iter()
            .any(|c| matches!(c, packet::Capability::LongLivedGracefulRestart(_)));
        assert!(!has_llgr, "no LLGR capability when llgr config is None");
    }

    // ---- RFC 8538 N-bit: gr_on_disconnect logic ----

    fn make_negotiated_gr(notification_enabled: bool) -> NegotiatedGr {
        NegotiatedGr {
            families: vec![Family::IPV4],
            restart_time: Duration::from_secs(90),
            notification_enabled,
        }
    }

    fn cease(subcode: u8) -> crate::fsm::SessionDownReason {
        crate::fsm::SessionDownReason::RemoteNotification(bgp::Message::Notification(
            rustybgp_packet::Notification::Other {
                code: 6,
                subcode,
                data: vec![],
            },
        ))
    }

    fn local_cease(subcode: u8) -> crate::fsm::SessionDownReason {
        crate::fsm::SessionDownReason::LocalNotification(bgp::Message::Notification(
            rustybgp_packet::Notification::Other {
                code: 6,
                subcode,
                data: vec![],
            },
        ))
    }

    #[test]
    fn gr_on_disconnect_tcp_drop_always_applies() {
        assert!(gr_on_disconnect(&None, make_negotiated_gr(false)).is_some());
        assert!(gr_on_disconnect(&None, make_negotiated_gr(true)).is_some());
    }

    #[test]
    fn gr_on_disconnect_io_error_always_applies() {
        let r = Some(crate::fsm::SessionDownReason::IoError);
        assert!(gr_on_disconnect(&r, make_negotiated_gr(false)).is_some());
        assert!(gr_on_disconnect(&r, make_negotiated_gr(true)).is_some());
    }

    #[test]
    fn gr_on_disconnect_remote_notification_requires_n_bit() {
        assert!(gr_on_disconnect(&Some(cease(0)), make_negotiated_gr(false)).is_none());
        assert!(gr_on_disconnect(&Some(cease(0)), make_negotiated_gr(true)).is_some());
    }

    #[test]
    fn gr_on_disconnect_hard_reset_never_applies() {
        let hard_reset = crate::fsm::SessionDownReason::RemoteNotification(
            bgp::Message::Notification(rustybgp_packet::Notification::CeaseHardReset),
        );
        assert!(gr_on_disconnect(&Some(hard_reset.clone()), make_negotiated_gr(false)).is_none());
        assert!(gr_on_disconnect(&Some(hard_reset), make_negotiated_gr(true)).is_none());
    }

    #[test]
    fn gr_on_disconnect_local_notification_requires_n_bit() {
        assert!(gr_on_disconnect(&Some(local_cease(0)), make_negotiated_gr(false)).is_none());
        assert!(gr_on_disconnect(&Some(local_cease(0)), make_negotiated_gr(true)).is_some());
    }

    #[test]
    fn gr_on_disconnect_local_hard_reset_never_applies() {
        let hard_reset = crate::fsm::SessionDownReason::LocalNotification(
            bgp::Message::Notification(rustybgp_packet::Notification::CeaseHardReset),
        );
        assert!(gr_on_disconnect(&Some(hard_reset), make_negotiated_gr(true)).is_none());
    }

    #[test]
    fn gr_on_disconnect_hold_timer_requires_n_bit() {
        let r = Some(crate::fsm::SessionDownReason::HoldTimerExpired);
        assert!(gr_on_disconnect(&r, make_negotiated_gr(false)).is_none());
        assert!(gr_on_disconnect(&r, make_negotiated_gr(true)).is_some());
    }

    #[test]
    fn gr_on_disconnect_admin_shutdown_never_applies() {
        let r = Some(crate::fsm::SessionDownReason::AdminShutdown);
        assert!(gr_on_disconnect(&r, make_negotiated_gr(false)).is_none());
        assert!(gr_on_disconnect(&r, make_negotiated_gr(true)).is_none());
    }

    #[test]
    fn gr_on_disconnect_fsm_error_never_applies() {
        let r = Some(crate::fsm::SessionDownReason::FsmError);
        assert!(gr_on_disconnect(&r, make_negotiated_gr(false)).is_none());
        assert!(gr_on_disconnect(&r, make_negotiated_gr(true)).is_none());
    }

    /// Tests for process_nlri_change() — the pure routing-update function.
    /// drain_messages() is used to inspect the actual BGP UPDATE/WITHDRAW content.
    mod process_nlri_change {
        use super::*;

        fn nlri(s: &str) -> packet::Nlri {
            s.parse().unwrap()
        }

        fn source(addr: &str) -> Arc<table::Source> {
            let ip: IpAddr = addr.parse().unwrap();
            Arc::new(table::Source::new(
                ip,
                IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)),
                65002,
                65001,
                Ipv4Addr::new(10, 0, 0, 1),
                PeerRole::Ebgp,
            ))
        }

        fn path(local_path_id: u32, source: Arc<table::Source>) -> table::Path {
            table::Path {
                local_path_id,
                source,
                nexthop: Some(bgp::Nexthop::V4(Ipv4Addr::new(1, 1, 1, 1))),
                attr: Arc::new(packet::PathAttributes::new(vec![
                    packet::Attribute::new_with_value(packet::Attribute::ORIGIN, 0).unwrap(),
                ])),
            }
        }

        fn ebgp_ctx() -> PeerExportContext {
            PeerExportContext {
                role: PeerRole::Ebgp,
                local_asn: 65001,
                local_addr: "127.0.0.1".parse().unwrap(),
                link_addr: None,
                confederation_id: 0,
            }
        }

        fn change(
            nlri: &packet::Nlri,
            best_changed: bool,
            any_changed: bool,
            replaced_path_id: Option<u32>,
            paths: Vec<table::Path>,
        ) -> table::NlriChange {
            table::NlriChange {
                family: Family::IPV4,
                net: nlri.clone(),
                dest_id: 1,
                best_changed,
                any_changed,
                replaced_path_id,
                current_paths: Arc::new(paths),
            }
        }

        /// Extract (nlri, path_id) pairs from reach entries in UPDATE messages.
        fn reach_entries(msgs: &[bgp::Message]) -> Vec<(packet::Nlri, u32)> {
            let mut out = Vec::new();
            for msg in msgs {
                if let bgp::Message::Update(bgp::Update::Reach { entries, .. }) = msg {
                    for e in entries {
                        out.push((e.nlri.clone(), e.path_id));
                    }
                }
            }
            out
        }

        /// Extract (nlri, path_id) pairs from unreach entries in UPDATE messages.
        fn unreach_entries(msgs: &[bgp::Message]) -> Vec<(packet::Nlri, u32)> {
            let mut out = Vec::new();
            for msg in msgs {
                if let bgp::Message::Update(bgp::Update::Unreach { entries, .. }) = msg {
                    for e in entries {
                        out.push((e.nlri.clone(), e.path_id));
                    }
                }
            }
            out
        }

        /// Extract the nexthop carried by each reach UPDATE message.
        fn reach_nexthops(msgs: &[bgp::Message]) -> Vec<Option<bgp::Nexthop>> {
            msgs.iter()
                .filter_map(|msg| match msg {
                    bgp::Message::Update(bgp::Update::Reach { nexthop, .. }) => Some(*nexthop),
                    _ => None,
                })
                .collect()
        }

        const SELF: &str = "10.0.0.1";
        const PEER: &str = "10.0.0.2";

        // ---- Non-Add-Path (effective_max=1) ----

        #[test]
        fn noop_when_best_unchanged() {
            let mut em = ExportMap::default();
            let mut pending = crate::peer_tx::PendingTx::new(false);
            let net = nlri("10.0.0.0/24");
            let update = change(&net, false, false, None, vec![]);

            process_nlri_change(
                &update,
                1,
                SELF.parse().unwrap(),
                &mut em,
                &mut pending,
                &ebgp_ctx(),
                None,
                None,
                None,
                None,
                None,
            );

            assert!(pending.is_empty());
            assert!(!em.was_sent(Family::IPV4, 1));
        }

        #[test]
        fn new_best_sends_update() {
            let mut em = ExportMap::default();
            let mut pending = crate::peer_tx::PendingTx::new(false);
            let net = nlri("10.0.0.0/24");
            let path = path(1, source(PEER));
            let update = change(&net, true, true, None, vec![path]);

            process_nlri_change(
                &update,
                1,
                SELF.parse().unwrap(),
                &mut em,
                &mut pending,
                &ebgp_ctx(),
                None,
                None,
                None,
                None,
                None,
            );

            assert!(em.was_sent(Family::IPV4, 1));
            assert!(em.contains_path(Family::IPV4, 1, 0)); // non-addpath uses path_id=0
            let msgs = pending.drain_messages(Family::IPV4);
            let reach = reach_entries(&msgs);
            assert_eq!(reach.len(), 1);
            assert_eq!(reach[0].0, net);
            assert_eq!(reach[0].1, 0); // path_id=0 on wire for non-addpath
        }

        #[test]
        fn withdraw_when_best_gone_and_was_sent() {
            let mut em = ExportMap::default();
            em.mark_sent(Family::IPV4, 1, 0);
            let mut pending = crate::peer_tx::PendingTx::new(false);
            let net = nlri("10.0.0.0/24");
            let update = change(&net, true, true, None, vec![]);

            process_nlri_change(
                &update,
                1,
                SELF.parse().unwrap(),
                &mut em,
                &mut pending,
                &ebgp_ctx(),
                None,
                None,
                None,
                None,
                None,
            );

            assert!(!em.was_sent(Family::IPV4, 1));
            let msgs = pending.drain_messages(Family::IPV4);
            let unreach = unreach_entries(&msgs);
            assert_eq!(unreach.len(), 1);
            assert_eq!(unreach[0].0, net);
        }

        #[test]
        fn spurious_withdraw_suppressed() {
            let mut em = ExportMap::default();
            let mut pending = crate::peer_tx::PendingTx::new(false);
            let net = nlri("10.0.0.0/24");
            let update = change(&net, true, true, None, vec![]);

            process_nlri_change(
                &update,
                1,
                SELF.parse().unwrap(),
                &mut em,
                &mut pending,
                &ebgp_ctx(),
                None,
                None,
                None,
                None,
                None,
            );

            assert!(pending.is_empty());
            assert!(!em.was_sent(Family::IPV4, 1));
        }

        // ---- export policy: NexthopAction::Unchanged vs pre-policy default ----

        fn nexthop_export_policy(action: table::NexthopAction) -> Arc<table::PolicyAssignment> {
            let mut ptable = table::PolicyTable::new();
            ptable
                .add_statement(
                    "st1",
                    vec![],
                    Some(table::Disposition::Accept),
                    table::Actions {
                        nexthop: Some(action),
                        ..Default::default()
                    },
                )
                .unwrap();
            ptable.add_policy("pol1", vec!["st1".to_string()]).unwrap();
            let (_, assignment) = ptable
                .add_assignment(
                    "peer",
                    table::PolicyDirection::Export,
                    table::Disposition::Accept,
                    vec!["pol1".to_string()],
                )
                .unwrap();
            assignment
        }

        #[test]
        fn ebgp_export_policy_nexthop_unchanged_preserves_third_party_nexthop() {
            let mut em = ExportMap::default();
            let mut pending = crate::peer_tx::PendingTx::new(false);
            let net = nlri("10.0.0.0/24");
            let mut p = path(1, source(PEER));
            // Third-party nexthop: neither this router's local_addr nor the peer's address.
            p.nexthop = Some(bgp::Nexthop::V4(Ipv4Addr::new(192, 168, 100, 1)));
            let update = change(&net, true, true, None, vec![p]);
            let policy = nexthop_export_policy(table::NexthopAction::Unchanged);

            process_nlri_change(
                &update,
                1,
                SELF.parse().unwrap(),
                &mut em,
                &mut pending,
                &ebgp_ctx(),
                Some(&policy),
                None,
                None,
                None,
                None,
            );

            let msgs = pending.drain_messages(Family::IPV4);
            assert_eq!(
                reach_nexthops(&msgs),
                vec![Some(bgp::Nexthop::V4(Ipv4Addr::new(192, 168, 100, 1)))],
                "NexthopAction::Unchanged must preserve the third-party nexthop, not force self"
            );
        }

        #[test]
        fn ebgp_export_without_policy_forces_self_nexthop() {
            let mut em = ExportMap::default();
            let mut pending = crate::peer_tx::PendingTx::new(false);
            let net = nlri("10.0.0.0/24");
            let mut p = path(1, source(PEER));
            p.nexthop = Some(bgp::Nexthop::V4(Ipv4Addr::new(192, 168, 100, 1)));
            let update = change(&net, true, true, None, vec![p]);

            process_nlri_change(
                &update,
                1,
                SELF.parse().unwrap(),
                &mut em,
                &mut pending,
                &ebgp_ctx(), // local_addr = 127.0.0.1
                None,
                None,
                None,
                None,
                None,
            );

            let msgs = pending.drain_messages(Family::IPV4);
            assert_eq!(
                reach_nexthops(&msgs),
                vec![Some(bgp::Nexthop::V4(Ipv4Addr::new(127, 0, 0, 1)))],
                "without a set-nexthop policy, eBGP export must force self-nexthop"
            );
        }

        #[test]
        fn ebgp_export_honors_addpath_explicit_nexthop() {
            // A route injected via the AddPath gRPC API (table::Source::local())
            // with an explicit nexthop must reach an eBGP peer unchanged, even
            // with no export policy configured (GoBGP parity).
            let mut em = ExportMap::default();
            let mut pending = crate::peer_tx::PendingTx::new(false);
            let net = nlri("10.0.0.0/24");
            let mut p = path(1, table::Source::local());
            p.nexthop = Some(bgp::Nexthop::V4(Ipv4Addr::new(192, 168, 100, 1)));
            let update = change(&net, true, true, None, vec![p]);

            process_nlri_change(
                &update,
                1,
                SELF.parse().unwrap(),
                &mut em,
                &mut pending,
                &ebgp_ctx(), // local_addr = 127.0.0.1
                None,
                None,
                None,
                None,
                None,
            );

            let msgs = pending.drain_messages(Family::IPV4);
            assert_eq!(
                reach_nexthops(&msgs),
                vec![Some(bgp::Nexthop::V4(Ipv4Addr::new(192, 168, 100, 1)))],
                "AddPath-injected explicit nexthop must be honored for eBGP export"
            );
        }

        #[test]
        fn ebgp_export_fills_self_for_addpath_unspecified_nexthop() {
            // A route injected via AddPath with nexthop=0.0.0.0 (the common
            // "let the router fill this in" convention) must still get
            // self-nexthop, matching GoBGP's IsUnspecified() check.
            let mut em = ExportMap::default();
            let mut pending = crate::peer_tx::PendingTx::new(false);
            let net = nlri("10.0.0.0/24");
            let mut p = path(1, table::Source::local());
            p.nexthop = Some(bgp::Nexthop::V4(Ipv4Addr::UNSPECIFIED));
            let update = change(&net, true, true, None, vec![p]);

            process_nlri_change(
                &update,
                1,
                SELF.parse().unwrap(),
                &mut em,
                &mut pending,
                &ebgp_ctx(), // local_addr = 127.0.0.1
                None,
                None,
                None,
                None,
                None,
            );

            let msgs = pending.drain_messages(Family::IPV4);
            assert_eq!(
                reach_nexthops(&msgs),
                vec![Some(bgp::Nexthop::V4(Ipv4Addr::new(127, 0, 0, 1)))],
                "AddPath nexthop=0.0.0.0 must still be filled with self-nexthop"
            );
        }

        // ---- export policy: as-prepend confed-awareness ----

        fn as_prepend_export_policy(asn: u32, repeat: u32) -> Arc<table::PolicyAssignment> {
            let mut ptable = table::PolicyTable::new();
            ptable
                .add_statement(
                    "st1",
                    vec![],
                    Some(table::Disposition::Accept),
                    table::Actions {
                        as_prepend: Some(table::AsPrependAction {
                            asn,
                            repeat,
                            use_left_most: false,
                        }),
                        ..Default::default()
                    },
                )
                .unwrap();
            ptable.add_policy("pol1", vec!["st1".to_string()]).unwrap();
            let (_, assignment) = ptable
                .add_assignment(
                    "peer",
                    table::PolicyDirection::Export,
                    table::Disposition::Accept,
                    vec!["pol1".to_string()],
                )
                .unwrap();
            assignment
        }

        #[test]
        fn confed_ebgp_export_policy_as_prepend_uses_confed_sequence() {
            let mut em = ExportMap::default();
            let mut pending = crate::peer_tx::PendingTx::new(false);
            let net = nlri("10.0.0.0/24");
            let p = path(1, source(PEER));
            let update = change(&net, true, true, None, vec![p]);
            let policy = as_prepend_export_policy(65100, 1);

            process_nlri_change(
                &update,
                1,
                SELF.parse().unwrap(),
                &mut em,
                &mut pending,
                &confed_ebgp_ctx(), // local_asn = 65001
                Some(&policy),
                None,
                None,
                None,
                None,
            );

            let msgs = pending.drain_messages(Family::IPV4);
            let attr = reach_attrs(&msgs).expect("reach message must be present");
            let aspath = attr
                .iter()
                .find(|a| a.code() == packet::Attribute::AS_PATH)
                .expect("AS_PATH must be present");
            let buf = aspath.binary().unwrap();
            assert_eq!(
                buf[0],
                packet::Attribute::AS_PATH_TYPE_CONFED_SEQ,
                "policy as-prepend for a ConfedEbgp peer must land in AS_CONFED_SEQUENCE"
            );
            assert_eq!(
                bgp::AsPathIter::new(aspath).flatten().collect::<Vec<u32>>(),
                vec![65001, 65100],
                "own Member-AS stays outermost; policy prepend follows inside the same segment"
            );
        }

        #[test]
        fn nonaddpath_echo_prevention() {
            let mut em = ExportMap::default();
            let mut pending = crate::peer_tx::PendingTx::new(false);
            let net = nlri("10.0.0.0/24");
            // Path from self — must not be echoed back
            let path = path(1, source(SELF));
            let update = change(&net, true, true, None, vec![path]);

            process_nlri_change(
                &update,
                1,
                SELF.parse().unwrap(),
                &mut em,
                &mut pending,
                &ebgp_ctx(),
                None,
                None,
                None,
                None,
                None,
            );

            assert!(pending.is_empty());
            assert!(!em.was_sent(Family::IPV4, 1));
        }

        #[test]
        fn advertise_then_withdraw_sequence() {
            let mut em = ExportMap::default();
            let mut pending = crate::peer_tx::PendingTx::new(false);
            let net = nlri("10.0.0.0/24");
            let remote = SELF.parse().unwrap();

            // 1. Advertise
            let path = path(1, source(PEER));
            process_nlri_change(
                &change(&net, true, true, None, vec![path]),
                1,
                remote,
                &mut em,
                &mut pending,
                &ebgp_ctx(),
                None,
                None,
                None,
                None,
                None,
            );
            assert!(em.was_sent(Family::IPV4, 1));
            pending.drain_messages(Family::IPV4); // flush

            // 2. Withdraw
            process_nlri_change(
                &change(&net, true, true, None, vec![]),
                1,
                remote,
                &mut em,
                &mut pending,
                &ebgp_ctx(),
                None,
                None,
                None,
                None,
                None,
            );
            assert!(!em.was_sent(Family::IPV4, 1));
            let msgs = pending.drain_messages(Family::IPV4);
            assert_eq!(unreach_entries(&msgs).len(), 1);
        }

        // ---- Add-Path (effective_max=2) ----

        #[test]
        fn noop_when_any_unchanged() {
            let mut em = ExportMap::new([Family::IPV4]);
            let mut pending = crate::peer_tx::PendingTx::new(true);
            let net = nlri("10.0.0.0/24");
            let path = path(1, source(PEER));
            let update = change(&net, false, false, None, vec![path]);

            process_nlri_change(
                &update,
                2,
                SELF.parse().unwrap(),
                &mut em,
                &mut pending,
                &ebgp_ctx(),
                None,
                None,
                None,
                None,
                None,
            );

            assert!(pending.is_empty());
        }

        #[test]
        fn new_paths_send_updates() {
            let mut em = ExportMap::new([Family::IPV4]);
            let mut pending = crate::peer_tx::PendingTx::new(true);
            let net = nlri("10.0.0.0/24");
            let src = source(PEER);
            let paths = vec![path(1, src.clone()), path(2, src.clone())];
            let update = change(&net, true, true, None, paths);

            process_nlri_change(
                &update,
                2,
                SELF.parse().unwrap(),
                &mut em,
                &mut pending,
                &ebgp_ctx(),
                None,
                None,
                None,
                None,
                None,
            );

            assert!(em.contains_path(Family::IPV4, 1, 1));
            assert!(em.contains_path(Family::IPV4, 1, 2));
            let msgs = pending.drain_messages(Family::IPV4);
            let reach = reach_entries(&msgs);
            let pids: std::collections::HashSet<u32> = reach.iter().map(|e| e.1).collect();
            assert!(pids.contains(&1));
            assert!(pids.contains(&2));
            assert!(reach.iter().all(|e| e.0 == net));
        }

        #[test]
        fn path_removed_sends_withdraw() {
            let mut em = ExportMap::new([Family::IPV4]);
            let net = nlri("10.0.0.0/24");
            em.mark_sent(Family::IPV4, 1, 1);
            em.mark_sent(Family::IPV4, 1, 2);
            let mut pending = crate::peer_tx::PendingTx::new(true);
            let src = source(PEER);
            // path_id=2 is removed; only path_id=1 remains
            let update = change(&net, true, true, None, vec![path(1, src)]);

            process_nlri_change(
                &update,
                2,
                SELF.parse().unwrap(),
                &mut em,
                &mut pending,
                &ebgp_ctx(),
                None,
                None,
                None,
                None,
                None,
            );

            assert!(em.contains_path(Family::IPV4, 1, 1));
            assert!(!em.contains_path(Family::IPV4, 1, 2));
            let msgs = pending.drain_messages(Family::IPV4);
            let unreach = unreach_entries(&msgs);
            assert_eq!(unreach.len(), 1);
            assert_eq!(unreach[0].1, 2);
        }

        #[test]
        fn replaced_path_readvertised() {
            let mut em = ExportMap::new([Family::IPV4]);
            let net = nlri("10.0.0.0/24");
            em.mark_sent(Family::IPV4, 1, 1);
            em.mark_sent(Family::IPV4, 1, 2);
            let mut pending = crate::peer_tx::PendingTx::new(true);
            let src = source(PEER);
            // path_id=1 was replaced (new attributes); path_id=2 unchanged
            let paths = vec![path(1, src.clone()), path(2, src)];
            let update = change(&net, false, true, Some(1), paths);

            process_nlri_change(
                &update,
                2,
                SELF.parse().unwrap(),
                &mut em,
                &mut pending,
                &ebgp_ctx(),
                None,
                None,
                None,
                None,
                None,
            );

            let msgs = pending.drain_messages(Family::IPV4);
            let reach = reach_entries(&msgs);
            // Only path_id=1 re-advertised; path_id=2 unchanged
            assert_eq!(reach.len(), 1);
            assert_eq!(reach[0].1, 1);
            assert!(unreach_entries(&msgs).is_empty());
        }

        #[test]
        fn new_path_pushes_existing_out_of_send_max() {
            // Before: export_map = {pid=1(rank1), pid=2(rank2)}, send_max=2
            // New path pid=3 arrives at rank1 → current_paths = [pid=3, pid=1, pid=2]
            // top-2 = [pid=3, pid=1]; pid=2 pushed out → WITHDRAW pid=2, UPDATE pid=3
            let mut em = ExportMap::new([Family::IPV4]);
            let net = nlri("10.0.0.0/24");
            em.mark_sent(Family::IPV4, 1, 1);
            em.mark_sent(Family::IPV4, 1, 2);
            let mut pending = crate::peer_tx::PendingTx::new(true);
            let src = source(PEER);
            let paths = vec![path(3, src.clone()), path(1, src.clone()), path(2, src)];
            let update = change(&net, true, true, None, paths);

            process_nlri_change(
                &update,
                2,
                SELF.parse().unwrap(),
                &mut em,
                &mut pending,
                &ebgp_ctx(),
                None,
                None,
                None,
                None,
                None,
            );

            assert!(em.contains_path(Family::IPV4, 1, 3));
            assert!(em.contains_path(Family::IPV4, 1, 1));
            assert!(!em.contains_path(Family::IPV4, 1, 2)); // pushed out
            let msgs = pending.drain_messages(Family::IPV4);
            let reach_pids: Vec<u32> = reach_entries(&msgs).into_iter().map(|e| e.1).collect();
            let unreach_pids: Vec<u32> = unreach_entries(&msgs).into_iter().map(|e| e.1).collect();
            assert!(reach_pids.contains(&3));
            assert!(!reach_pids.contains(&1)); // already sent, no re-advertise
            assert_eq!(unreach_pids, vec![2]);
        }

        #[test]
        fn path_deleted_pulls_outside_path_into_send_max() {
            // Before: export_map = {pid=1(rank1), pid=2(rank2)}, send_max=2
            // paths = [pid=1(rank1), pid=2(rank2), pid=3(rank3)] — pid=3 outside window
            // Delete pid=1 → current_paths = [pid=2(rank1), pid=3(rank2)]
            // top-2 = [pid=2, pid=3]: WITHDRAW pid=1, UPDATE pid=3 (enters window)
            let mut em = ExportMap::new([Family::IPV4]);
            let net = nlri("10.0.0.0/24");
            em.mark_sent(Family::IPV4, 1, 1);
            em.mark_sent(Family::IPV4, 1, 2);
            let mut pending = crate::peer_tx::PendingTx::new(true);
            let src = source(PEER);
            // pid=1 was removed; remaining: pid=2, pid=3
            let paths = vec![path(2, src.clone()), path(3, src)];
            let update = change(&net, true, true, None, paths);

            process_nlri_change(
                &update,
                2,
                SELF.parse().unwrap(),
                &mut em,
                &mut pending,
                &ebgp_ctx(),
                None,
                None,
                None,
                None,
                None,
            );

            assert!(!em.contains_path(Family::IPV4, 1, 1)); // withdrawn
            assert!(em.contains_path(Family::IPV4, 1, 2)); // kept
            assert!(em.contains_path(Family::IPV4, 1, 3)); // entered window
            let msgs = pending.drain_messages(Family::IPV4);
            let reach_pids: Vec<u32> = reach_entries(&msgs).into_iter().map(|e| e.1).collect();
            let unreach_pids: Vec<u32> = unreach_entries(&msgs).into_iter().map(|e| e.1).collect();
            assert!(reach_pids.contains(&3));
            assert!(!reach_pids.contains(&2)); // already sent
            assert_eq!(unreach_pids, vec![1]);
        }

        #[test]
        fn all_paths_removed_withdraws_all() {
            let mut em = ExportMap::new([Family::IPV4]);
            let net = nlri("10.0.0.0/24");
            em.mark_sent(Family::IPV4, 1, 1);
            em.mark_sent(Family::IPV4, 1, 2);
            let mut pending = crate::peer_tx::PendingTx::new(true);
            let update = change(&net, true, true, None, vec![]);

            process_nlri_change(
                &update,
                2,
                SELF.parse().unwrap(),
                &mut em,
                &mut pending,
                &ebgp_ctx(),
                None,
                None,
                None,
                None,
                None,
            );

            assert!(!em.was_sent(Family::IPV4, 1));
            let msgs = pending.drain_messages(Family::IPV4);
            let unreach_pids: std::collections::HashSet<u32> =
                unreach_entries(&msgs).into_iter().map(|e| e.1).collect();
            assert!(unreach_pids.contains(&1));
            assert!(unreach_pids.contains(&2));
        }

        #[test]
        fn addpath_echo_prevention() {
            let mut em = ExportMap::new([Family::IPV4]);
            let mut pending = crate::peer_tx::PendingTx::new(true);
            let net = nlri("10.0.0.0/24");
            // Both paths from self — neither should be sent
            let self_src = source(SELF);
            let paths = vec![path(1, self_src.clone()), path(2, self_src)];
            let update = change(&net, true, true, None, paths);

            process_nlri_change(
                &update,
                2,
                SELF.parse().unwrap(),
                &mut em,
                &mut pending,
                &ebgp_ctx(),
                None,
                None,
                None,
                None,
                None,
            );

            assert!(pending.is_empty());
            assert!(!em.was_sent(Family::IPV4, 1));
        }

        #[test]
        fn mixed_self_and_peer_paths() {
            // Only peer paths should be sent; self paths filtered out
            let mut em = ExportMap::new([Family::IPV4]);
            let mut pending = crate::peer_tx::PendingTx::new(true);
            let net = nlri("10.0.0.0/24");
            let self_src = source(SELF);
            let peer_src = source(PEER);
            let paths = vec![
                path(1, peer_src.clone()),
                path(2, self_src), // filtered
                path(3, peer_src),
            ];
            let update = change(&net, true, true, None, paths);

            // send_max=3 but only 2 peer paths after echo filter
            process_nlri_change(
                &update,
                3,
                SELF.parse().unwrap(),
                &mut em,
                &mut pending,
                &ebgp_ctx(),
                None,
                None,
                None,
                None,
                None,
            );

            assert!(em.contains_path(Family::IPV4, 1, 1));
            assert!(!em.contains_path(Family::IPV4, 1, 2)); // self path not sent
            assert!(em.contains_path(Family::IPV4, 1, 3));
            let msgs = pending.drain_messages(Family::IPV4);
            let reach_pids: Vec<u32> = reach_entries(&msgs).into_iter().map(|e| e.1).collect();
            assert_eq!(reach_pids.len(), 2);
            assert!(reach_pids.contains(&1));
            assert!(reach_pids.contains(&3));
        }
        // ---- iBGP split horizon ----

        fn ibgp_source(addr: &str) -> Arc<table::Source> {
            let ip: IpAddr = addr.parse().unwrap();
            Arc::new(table::Source::new(
                ip,
                IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)),
                65001,
                65001,
                Ipv4Addr::new(10, 0, 0, 1),
                PeerRole::Ibgp,
            ))
        }

        fn ibgp_ctx() -> PeerExportContext {
            PeerExportContext {
                role: PeerRole::Ibgp,
                local_asn: 65001,
                local_addr: "127.0.0.1".parse().unwrap(),
                link_addr: None,
                confederation_id: 0,
            }
        }

        #[test]
        fn ibgp_split_horizon_suppresses_ibgp_learned_route() {
            let mut em = ExportMap::default();
            let mut pending = crate::peer_tx::PendingTx::new(false);
            let net = nlri("10.0.0.0/24");
            // Route learned from an iBGP peer (remote_asn == local_asn)
            let path = path(1, ibgp_source(PEER));
            let update = change(&net, true, true, None, vec![path]);

            process_nlri_change(
                &update,
                1,
                SELF.parse().unwrap(),
                &mut em,
                &mut pending,
                &ibgp_ctx(),
                None,
                None,
                None,
                None,
                None,
            );

            // Split horizon: iBGP-learned route must not be forwarded to iBGP peer
            assert!(pending.is_empty());
            assert!(!em.was_sent(Family::IPV4, 1));
        }

        #[test]
        fn ibgp_split_horizon_withdraws_when_best_becomes_ibgp() {
            let mut em = ExportMap::default();
            let net = nlri("10.0.0.0/24");
            // Previously sent an eBGP-learned best
            em.mark_sent(Family::IPV4, 1, 0);
            let mut pending = crate::peer_tx::PendingTx::new(false);
            // New best is iBGP-learned
            let path = path(1, ibgp_source(PEER));
            let update = change(&net, true, true, None, vec![path]);

            process_nlri_change(
                &update,
                1,
                SELF.parse().unwrap(),
                &mut em,
                &mut pending,
                &ibgp_ctx(),
                None,
                None,
                None,
                None,
                None,
            );

            // Must send a withdrawal for the previously-sent route
            assert!(!em.was_sent(Family::IPV4, 1));
            let msgs = pending.drain_messages(Family::IPV4);
            assert_eq!(unreach_entries(&msgs).len(), 1);
        }

        #[test]
        fn ibgp_forwards_ebgp_learned_route() {
            let mut em = ExportMap::default();
            let mut pending = crate::peer_tx::PendingTx::new(false);
            let net = nlri("10.0.0.0/24");
            // Route learned from an eBGP peer (remote_asn != local_asn)
            let path = path(1, source(PEER)); // source() uses remote_asn=65002
            let update = change(&net, true, true, None, vec![path]);

            process_nlri_change(
                &update,
                1,
                SELF.parse().unwrap(),
                &mut em,
                &mut pending,
                &ibgp_ctx(),
                None,
                None,
                None,
                None,
                None,
            );

            // eBGP-learned route CAN be forwarded to iBGP peer
            assert!(em.was_sent(Family::IPV4, 1));
            let msgs = pending.drain_messages(Family::IPV4);
            assert_eq!(reach_entries(&msgs).len(), 1);
        }

        #[test]
        fn ibgp_split_horizon_addpath_filters_ibgp_paths() {
            let mut em = ExportMap::new([Family::IPV4]);
            let mut pending = crate::peer_tx::PendingTx::new(true);
            let net = nlri("10.0.0.0/24");
            let paths = vec![
                path(1, ibgp_source(PEER)), // iBGP-learned — must be filtered
                path(2, source(PEER)),      // eBGP-learned — may be forwarded
            ];
            let update = change(&net, true, true, None, paths);

            process_nlri_change(
                &update,
                2,
                SELF.parse().unwrap(),
                &mut em,
                &mut pending,
                &ibgp_ctx(),
                None,
                None,
                None,
                None,
                None,
            );

            // Only the eBGP-learned path (pid=2) should be advertised
            assert!(!em.contains_path(Family::IPV4, 1, 1));
            assert!(em.contains_path(Family::IPV4, 1, 2));
            let msgs = pending.drain_messages(Family::IPV4);
            let reach = reach_entries(&msgs);
            assert_eq!(reach.len(), 1);
            assert_eq!(reach[0].1, 2);
        }

        // ---- export_attrs / pre_policy_defaults per-role correctness ----

        fn attr_with_local_pref() -> Arc<packet::PathAttributes> {
            Arc::new(packet::PathAttributes::new(vec![
                packet::Attribute::new_with_value(packet::Attribute::ORIGIN, 0).unwrap(),
                packet::Attribute::new_with_value(packet::Attribute::LOCAL_PREF, 200).unwrap(),
            ]))
        }

        fn attr_with_aspath() -> Arc<packet::PathAttributes> {
            Arc::new(packet::PathAttributes::new(vec![
                packet::Attribute::new_with_value(packet::Attribute::ORIGIN, 0).unwrap(),
                packet::Attribute::empty_as_path(),
            ]))
        }

        fn attr_with_med() -> Arc<packet::PathAttributes> {
            Arc::new(packet::PathAttributes::new(vec![
                packet::Attribute::new_with_value(packet::Attribute::ORIGIN, 0).unwrap(),
                packet::Attribute::new_with_value(packet::Attribute::MULTI_EXIT_DESC, 50).unwrap(),
            ]))
        }

        #[test]
        fn ebgp_export_strips_local_pref() {
            let ctx = ebgp_ctx();
            let exported = ctx.export_attrs(&attr_with_local_pref());
            assert!(
                exported
                    .iter()
                    .all(|a| a.code() != packet::Attribute::LOCAL_PREF),
                "LOCAL_PREF must be stripped for eBGP"
            );
        }

        #[test]
        fn ibgp_export_keeps_local_pref() {
            let ctx = ibgp_ctx();
            let exported = ctx.export_attrs(&attr_with_local_pref());
            assert!(
                exported
                    .iter()
                    .any(|a| a.code() == packet::Attribute::LOCAL_PREF),
                "LOCAL_PREF must be preserved for iBGP"
            );
        }

        #[test]
        fn ebgp_export_prepends_aspath() {
            let ctx = ebgp_ctx();
            let exported = ctx.export_attrs(&attr_with_aspath());
            let aspath = exported
                .iter()
                .find(|a| a.code() == packet::Attribute::AS_PATH)
                .expect("AS_PATH must be present");
            // After prepend, AS_PATH origin should be local_asn (65001)
            assert_eq!(aspath.as_path_origin(), Some(65001));
        }

        #[test]
        fn ibgp_export_does_not_prepend_aspath() {
            let ctx = ibgp_ctx();
            let original = attr_with_aspath();
            let exported = ctx.export_attrs(&original);
            let aspath = exported
                .iter()
                .find(|a| a.code() == packet::Attribute::AS_PATH)
                .expect("AS_PATH must be present after iBGP export");
            assert_eq!(
                aspath.as_path_origin(),
                None,
                "iBGP export must not prepend local ASN to AS_PATH"
            );
        }

        #[test]
        fn ibgp_export_injects_local_pref_when_absent() {
            let ctx = ibgp_ctx();
            let exported = ctx.export_attrs(&attr_with_aspath());
            assert!(
                exported
                    .iter()
                    .any(|a| a.code() == packet::Attribute::LOCAL_PREF
                        && a.value() == Some(packet::Attribute::DEFAULT_LOCAL_PREF)),
                "iBGP export must inject LOCAL_PREF=100 when absent"
            );
        }

        #[test]
        fn ebgp_export_attrs_does_not_touch_med() {
            // MED stripping for eBGP happens in pre_policy_defaults(), called
            // *before* export policy runs, not in export_attrs() (which runs
            // after policy). See pre_policy_defaults_*_med_* tests below.
            let ctx = ebgp_ctx();
            let exported = ctx.export_attrs(&attr_with_med());
            assert!(
                exported.iter().any(
                    |a| a.code() == packet::Attribute::MULTI_EXIT_DESC && a.value() == Some(50)
                ),
                "export_attrs() must not strip MED -- that would undo a set-med export policy"
            );
        }

        #[test]
        fn pre_policy_defaults_strips_med_for_ebgp() {
            let ctx = ebgp_ctx();
            let mut attr = attr_with_med();
            let mut nexthop = Some(bgp::Nexthop::V4(Ipv4Addr::new(10, 0, 0, 1)));
            ctx.pre_policy_defaults(&mut attr, &mut nexthop, Family::IPV4, false);
            assert!(
                attr.iter()
                    .all(|a| a.code() != packet::Attribute::MULTI_EXIT_DESC),
                "a received MED must be cleared for eBGP before export policy runs"
            );
        }

        #[test]
        fn pre_policy_defaults_keeps_med_for_ibgp() {
            let ctx = ibgp_ctx();
            let mut attr = attr_with_med();
            let mut nexthop = Some(bgp::Nexthop::V4(Ipv4Addr::new(10, 0, 0, 1)));
            ctx.pre_policy_defaults(&mut attr, &mut nexthop, Family::IPV4, false);
            assert!(
                attr.iter().any(
                    |a| a.code() == packet::Attribute::MULTI_EXIT_DESC && a.value() == Some(50)
                ),
                "MED must be passed through for iBGP"
            );
        }

        #[test]
        fn pre_policy_defaults_keeps_med_for_confed_ebgp() {
            let ctx = confed_ebgp_ctx();
            let mut attr = attr_with_med();
            let mut nexthop = Some(bgp::Nexthop::V4(Ipv4Addr::new(10, 0, 0, 1)));
            ctx.pre_policy_defaults(&mut attr, &mut nexthop, Family::IPV4, false);
            assert!(
                attr.iter().any(
                    |a| a.code() == packet::Attribute::MULTI_EXIT_DESC && a.value() == Some(50)
                ),
                "confederation members are treated as internal (RFC 5065): MED must survive"
            );
        }

        #[test]
        fn ibgp_export_keeps_med() {
            let ctx = ibgp_ctx();
            let exported = ctx.export_attrs(&attr_with_med());
            assert!(
                exported.iter().any(
                    |a| a.code() == packet::Attribute::MULTI_EXIT_DESC && a.value() == Some(50)
                ),
                "MED must be passed through for iBGP"
            );
        }

        fn attr_with_originator_id() -> Arc<packet::PathAttributes> {
            Arc::new(packet::PathAttributes::new(vec![
                packet::Attribute::new_with_value(packet::Attribute::ORIGIN, 0).unwrap(),
                packet::Attribute::new_with_value(packet::Attribute::ORIGINATOR_ID, 0x0a000001)
                    .unwrap(),
            ]))
        }

        fn attr_with_cluster_list() -> Arc<packet::PathAttributes> {
            Arc::new(packet::PathAttributes::new(vec![
                packet::Attribute::new_with_value(packet::Attribute::ORIGIN, 0).unwrap(),
                packet::Attribute::new_with_bin(
                    packet::Attribute::CLUSTER_LIST,
                    vec![0x00, 0x00, 0xff, 0x01],
                )
                .unwrap(),
            ]))
        }

        #[test]
        fn ebgp_export_strips_originator_id() {
            let ctx = ebgp_ctx();
            let exported = ctx.export_attrs(&attr_with_originator_id());
            assert!(
                exported
                    .iter()
                    .all(|a| a.code() != packet::Attribute::ORIGINATOR_ID),
                "ORIGINATOR_ID must be stripped for eBGP"
            );
        }

        #[test]
        fn ebgp_export_strips_cluster_list() {
            let ctx = ebgp_ctx();
            let exported = ctx.export_attrs(&attr_with_cluster_list());
            assert!(
                exported
                    .iter()
                    .all(|a| a.code() != packet::Attribute::CLUSTER_LIST),
                "CLUSTER_LIST must be stripped for eBGP"
            );
        }

        #[test]
        fn ibgp_export_keeps_originator_id() {
            let ctx = ibgp_ctx();
            let exported = ctx.export_attrs(&attr_with_originator_id());
            assert!(
                exported
                    .iter()
                    .any(|a| a.code() == packet::Attribute::ORIGINATOR_ID),
                "ORIGINATOR_ID must be preserved for iBGP"
            );
        }

        #[test]
        fn ibgp_export_keeps_cluster_list() {
            let ctx = ibgp_ctx();
            let exported = ctx.export_attrs(&attr_with_cluster_list());
            assert!(
                exported
                    .iter()
                    .any(|a| a.code() == packet::Attribute::CLUSTER_LIST),
                "CLUSTER_LIST must be preserved for iBGP"
            );
        }

        #[test]
        fn rs_client_export_passes_attrs_unchanged() {
            let ctx = rs_client_ctx();
            // RS client must pass attrs as-is: no stripping, no LOCAL_PREF injection.
            let attrs = attr_with_originator_id();
            let exported = ctx.export_attrs(&attrs);
            assert_eq!(
                exported.len(),
                attrs.len(),
                "RS client must not add or remove any attributes"
            );
            assert!(
                exported
                    .iter()
                    .any(|a| a.code() == packet::Attribute::ORIGINATOR_ID),
                "RS client must preserve ORIGINATOR_ID"
            );
            assert!(
                exported
                    .iter()
                    .all(|a| a.code() != packet::Attribute::LOCAL_PREF),
                "RS client must not inject LOCAL_PREF"
            );
        }

        fn attr_with_opaque_transitive() -> Arc<packet::PathAttributes> {
            Arc::new(packet::PathAttributes::new(vec![
                packet::Attribute::new_with_value(packet::Attribute::ORIGIN, 0).unwrap(),
                // Unknown optional transitive (code=200, flags=optional|transitive)
                packet::Attribute::new_opaque(
                    200,
                    packet::Attribute::FLAG_PARTIAL
                        | 0x40 /* transitive */
                        | 0x80, /* optional */
                    vec![0x01, 0x02, 0x03],
                ),
            ]))
        }

        fn attr_with_opaque_non_transitive() -> Arc<packet::PathAttributes> {
            Arc::new(packet::PathAttributes::new(vec![
                packet::Attribute::new_with_value(packet::Attribute::ORIGIN, 0).unwrap(),
                // Unknown optional non-transitive (code=201, flags=optional only)
                packet::Attribute::new_opaque(
                    201,
                    0x80, /* optional */
                    vec![0x04, 0x05, 0x06],
                ),
            ]))
        }

        #[test]
        fn opaque_transitive_attr_forwarded_with_partial_bit() {
            // RFC 4271 §5.1.4: unknown optional transitive attrs are forwarded
            // with PARTIAL bit set, for every peer role.
            for ctx in [ebgp_ctx(), ibgp_ctx(), rs_client_ctx()] {
                let exported = ctx.export_attrs(&attr_with_opaque_transitive());
                let opaque = exported.iter().find(|a| a.code() == 200);
                assert!(
                    opaque.is_some(),
                    "unknown optional transitive attr must be forwarded (role: {:?})",
                    ctx.role
                );
                assert!(
                    opaque.unwrap().flags() & packet::Attribute::FLAG_PARTIAL != 0,
                    "PARTIAL bit must be set on forwarded unknown transitive attr (role: {:?})",
                    ctx.role
                );
            }
        }

        #[test]
        fn opaque_non_transitive_attr_discarded() {
            // RFC 4271 §5.1.4: unknown optional non-transitive attrs are discarded.
            for ctx in [ebgp_ctx(), ibgp_ctx(), rs_client_ctx()] {
                let exported = ctx.export_attrs(&attr_with_opaque_non_transitive());
                assert!(
                    exported.iter().all(|a| a.code() != 201),
                    "unknown optional non-transitive attr must be discarded (role: {:?})",
                    ctx.role
                );
            }
        }

        fn aigp_attr() -> Arc<bgp::PathAttributes> {
            // AIGP TLV: type=1, len=11, value=8-byte metric (all zeros)
            let aigp_tlv: Vec<u8> = vec![1, 0, 11, 0, 0, 0, 0, 0, 0, 0, 0];
            Arc::new(packet::PathAttributes::new(vec![
                bgp::Attribute::new_with_bin(bgp::Attribute::AIGP, aigp_tlv).unwrap(),
            ]))
        }

        #[test]
        fn ebgp_export_strips_aigp() {
            // AIGP is optional non-transitive (RFC 7311 §2.1); must not cross AS boundaries.
            let exported = ebgp_ctx().export_attrs(&aigp_attr());
            assert!(
                exported.iter().all(|a| a.code() != bgp::Attribute::AIGP),
                "eBGP export must strip AIGP"
            );
        }

        #[test]
        fn ibgp_export_keeps_aigp() {
            // AIGP is iBGP-safe: non-transitive attrs are forwarded within the AS.
            let exported = ibgp_ctx().export_attrs(&aigp_attr());
            assert!(
                exported.iter().any(|a| a.code() == bgp::Attribute::AIGP),
                "iBGP export must keep AIGP"
            );
        }

        #[test]
        fn pre_policy_defaults_rewrites_nexthop_for_ebgp() {
            let ctx = ebgp_ctx(); // local_addr = 127.0.0.1
            let mut attr = Arc::new(packet::PathAttributes::default());
            let original = bgp::Nexthop::V4(Ipv4Addr::new(10, 0, 0, 1));
            let mut nexthop = Some(original);
            ctx.pre_policy_defaults(&mut attr, &mut nexthop, Family::IPV4, false);
            assert_eq!(
                nexthop,
                Some(bgp::Nexthop::V4(Ipv4Addr::new(127, 0, 0, 1))),
                "eBGP nexthop must be rewritten to local_addr"
            );
        }

        #[test]
        fn pre_policy_defaults_keeps_nexthop_for_ibgp() {
            let ctx = ibgp_ctx();
            let mut attr = Arc::new(packet::PathAttributes::default());
            let original = bgp::Nexthop::V4(Ipv4Addr::new(10, 0, 0, 1));
            let mut nexthop = Some(original);
            ctx.pre_policy_defaults(&mut attr, &mut nexthop, Family::IPV4, false);
            assert_eq!(nexthop, Some(original), "iBGP nexthop must be unchanged");
        }

        // ---- pre_policy_defaults: locally-injected explicit nexthop (GoBGP parity) ----

        #[test]
        fn pre_policy_defaults_honors_explicit_local_nexthop_for_ebgp() {
            let ctx = ebgp_ctx(); // local_addr = 127.0.0.1
            let mut attr = Arc::new(packet::PathAttributes::default());
            let explicit = bgp::Nexthop::V4(Ipv4Addr::new(192, 168, 1, 1));
            let mut nexthop = Some(explicit);
            ctx.pre_policy_defaults(&mut attr, &mut nexthop, Family::IPV4, true);
            assert_eq!(
                nexthop,
                Some(explicit),
                "a locally-injected route's explicit nexthop must be honored for eBGP"
            );
        }

        #[test]
        fn pre_policy_defaults_fills_self_for_local_unspecified_nexthop_ebgp() {
            let ctx = ebgp_ctx(); // local_addr = 127.0.0.1
            let mut attr = Arc::new(packet::PathAttributes::default());
            let mut nexthop = Some(bgp::Nexthop::V4(Ipv4Addr::UNSPECIFIED));
            ctx.pre_policy_defaults(&mut attr, &mut nexthop, Family::IPV4, true);
            assert_eq!(
                nexthop,
                Some(bgp::Nexthop::V4(Ipv4Addr::new(127, 0, 0, 1))),
                "0.0.0.0 on a locally-injected route is a sentinel for self-nexthop"
            );
        }

        #[test]
        fn pre_policy_defaults_honors_explicit_local_nexthop_for_ibgp() {
            let ctx = ibgp_ctx();
            let mut attr = Arc::new(packet::PathAttributes::default());
            let explicit = bgp::Nexthop::V4(Ipv4Addr::new(192, 168, 1, 1));
            let mut nexthop = Some(explicit);
            ctx.pre_policy_defaults(&mut attr, &mut nexthop, Family::IPV4, true);
            assert_eq!(
                nexthop,
                Some(explicit),
                "a locally-injected route's explicit nexthop must be honored for iBGP too"
            );
        }

        #[test]
        fn pre_policy_defaults_fills_self_for_local_unspecified_nexthop_ibgp() {
            let ctx = ibgp_ctx(); // local_addr = 127.0.0.1
            let mut attr = Arc::new(packet::PathAttributes::default());
            let mut nexthop = Some(bgp::Nexthop::V4(Ipv4Addr::UNSPECIFIED));
            ctx.pre_policy_defaults(&mut attr, &mut nexthop, Family::IPV4, true);
            assert_eq!(
                nexthop,
                Some(bgp::Nexthop::V4(Ipv4Addr::new(127, 0, 0, 1))),
                "0.0.0.0 on a locally-injected route must be filled with self for iBGP too"
            );
        }

        #[test]
        fn pre_policy_defaults_ignores_is_local_for_peer_received_ebgp() {
            // A peer-received route (is_local=false) must still be forced to
            // self-nexthop for eBGP regardless of the nexthop value -- is_local
            // only changes behavior for locally-injected routes.
            let ctx = ebgp_ctx();
            let mut attr = Arc::new(packet::PathAttributes::default());
            let mut nexthop = Some(bgp::Nexthop::V4(Ipv4Addr::new(192, 168, 1, 1)));
            ctx.pre_policy_defaults(&mut attr, &mut nexthop, Family::IPV4, false);
            assert_eq!(
                nexthop,
                Some(bgp::Nexthop::V4(Ipv4Addr::new(127, 0, 0, 1))),
                "peer-received nexthop must still be forced to self for eBGP"
            );
        }

        // ---- Confederation: export_attrs / pre_policy_defaults ----

        fn confed_ebgp_ctx() -> PeerExportContext {
            PeerExportContext {
                role: PeerRole::ConfedEbgp,
                local_asn: 65001,
                local_addr: "127.0.0.1".parse().unwrap(),
                link_addr: None,
                confederation_id: 65000,
            }
        }

        fn ebgp_confed_ctx() -> PeerExportContext {
            PeerExportContext {
                role: PeerRole::Ebgp,
                local_asn: 65001,
                local_addr: "127.0.0.1".parse().unwrap(),
                link_addr: None,
                confederation_id: 65000,
            }
        }

        fn attr_with_confed_seq() -> Arc<packet::PathAttributes> {
            // AS_PATH: AS_CONFED_SEQ [65002] followed by AS_SEQ [65100]
            let mut data: Vec<u8> = vec![packet::Attribute::AS_PATH_TYPE_CONFED_SEQ, 1];
            data.extend_from_slice(&65002u32.to_be_bytes());
            data.extend_from_slice(&[packet::Attribute::AS_PATH_TYPE_SEQ, 1]);
            data.extend_from_slice(&65100u32.to_be_bytes());
            Arc::new(packet::PathAttributes::new(vec![
                packet::Attribute::new_with_value(packet::Attribute::ORIGIN, 0).unwrap(),
                packet::Attribute::new_with_value(packet::Attribute::LOCAL_PREF, 100).unwrap(),
                packet::Attribute::new_with_bin(packet::Attribute::AS_PATH, data).unwrap(),
            ]))
        }

        #[test]
        fn confed_ebgp_export_attrs_prepends_confed_seq() {
            let ctx = confed_ebgp_ctx();
            let exported = ctx.export_attrs(&attr_with_aspath());
            let aspath = exported
                .iter()
                .find(|a| a.code() == packet::Attribute::AS_PATH)
                .expect("AS_PATH must be present");
            let buf = aspath.binary().unwrap();
            assert_eq!(
                buf[0],
                packet::Attribute::AS_PATH_TYPE_CONFED_SEQ,
                "first segment must be AS_CONFED_SEQ"
            );
            assert_eq!(buf[1], 1, "segment must have one entry");
            let asn = u32::from_be_bytes([buf[2], buf[3], buf[4], buf[5]]);
            assert_eq!(asn, 65001, "prepended ASN must be local_asn");
        }

        #[test]
        fn confed_ebgp_export_attrs_retains_local_pref() {
            let ctx = confed_ebgp_ctx();
            let attrs = Arc::new(packet::PathAttributes::new(vec![
                packet::Attribute::new_with_value(packet::Attribute::ORIGIN, 0).unwrap(),
                packet::Attribute::new_with_value(packet::Attribute::LOCAL_PREF, 200).unwrap(),
            ]));
            let exported = ctx.export_attrs(&attrs);
            assert!(
                exported
                    .iter()
                    .any(|a| a.code() == packet::Attribute::LOCAL_PREF),
                "ConfedEbgp must retain LOCAL_PREF"
            );
        }

        #[test]
        fn ebgp_with_confederation_strips_confed_and_prepends_id() {
            let ctx = ebgp_confed_ctx();
            let exported = ctx.export_attrs(&attr_with_confed_seq());
            let aspath = exported
                .iter()
                .find(|a| a.code() == packet::Attribute::AS_PATH)
                .expect("AS_PATH must be present");
            let buf = aspath.binary().unwrap();
            // First segment must be AS_SEQUENCE with confederation_id (65000)
            assert_eq!(
                buf[0],
                packet::Attribute::AS_PATH_TYPE_SEQ,
                "first segment must be AS_SEQUENCE"
            );
            let prepended = u32::from_be_bytes([buf[2], buf[3], buf[4], buf[5]]);
            assert_eq!(prepended, 65000, "prepended ASN must be confederation_id");
            // No CONFED segments must remain
            assert!(
                !buf.iter().any(|&b| {
                    b == packet::Attribute::AS_PATH_TYPE_CONFED_SEQ
                        || b == packet::Attribute::AS_PATH_TYPE_CONFED_SET
                }),
                "CONFED segments must be stripped"
            );
            // LOCAL_PREF must be gone
            assert!(
                exported
                    .iter()
                    .all(|a| a.code() != packet::Attribute::LOCAL_PREF),
                "LOCAL_PREF must be stripped for Ebgp"
            );
        }

        #[test]
        fn confed_ebgp_pre_policy_defaults_rewrites_nexthop_to_local() {
            let ctx = confed_ebgp_ctx(); // local_addr = 127.0.0.1
            let mut attr = Arc::new(packet::PathAttributes::default());
            let original = bgp::Nexthop::V4(Ipv4Addr::new(10, 0, 0, 1));
            let mut nexthop = Some(original);
            ctx.pre_policy_defaults(&mut attr, &mut nexthop, Family::IPV4, false);
            assert_eq!(
                nexthop,
                Some(bgp::Nexthop::V4(Ipv4Addr::new(127, 0, 0, 1))),
                "ConfedEbgp nexthop must be rewritten to local_addr"
            );
        }

        // ---- Route Reflector: split horizon relaxation ----

        fn rr_client_source(addr: &str) -> Arc<table::Source> {
            let ip: IpAddr = addr.parse().unwrap();
            Arc::new(table::Source::new(
                ip,
                IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)),
                65001,
                65001,
                Ipv4Addr::new(10, 0, 0, 1),
                PeerRole::IbgpRrClient,
            ))
        }

        fn ibgp_rr_client_ctx() -> PeerExportContext {
            PeerExportContext {
                role: PeerRole::IbgpRrClient,
                local_asn: 65001,
                local_addr: "127.0.0.1".parse().unwrap(),
                link_addr: None,
                confederation_id: 0,
            }
        }

        const CLUSTER_ID: Ipv4Addr = Ipv4Addr::new(1, 0, 0, 1);

        // non-client source -> non-client dest: still suppressed in RR mode
        #[test]
        fn rr_non_client_to_non_client_suppressed() {
            let mut em = ExportMap::default();
            let mut pending = crate::peer_tx::PendingTx::new(false);
            let net = nlri("10.0.0.0/24");
            let p = path(1, ibgp_source(PEER));
            let update = change(&net, true, true, None, vec![p]);

            process_nlri_change(
                &update,
                1,
                SELF.parse().unwrap(),
                &mut em,
                &mut pending,
                &ibgp_ctx(),
                None,
                Some(CLUSTER_ID),
                None,
                None,
                None,
            );

            assert!(pending.is_empty());
            assert!(!em.was_sent(Family::IPV4, 1));
        }

        // rr-client source -> non-client dest: forwarded in RR mode
        #[test]
        fn rr_client_source_forwarded_to_non_client() {
            let mut em = ExportMap::default();
            let mut pending = crate::peer_tx::PendingTx::new(false);
            let net = nlri("10.0.0.0/24");
            let p = path(1, rr_client_source(PEER));
            let update = change(&net, true, true, None, vec![p]);

            process_nlri_change(
                &update,
                1,
                SELF.parse().unwrap(),
                &mut em,
                &mut pending,
                &ibgp_ctx(),
                None,
                Some(CLUSTER_ID),
                None,
                None,
                None,
            );

            assert!(em.was_sent(Family::IPV4, 1));
            assert_eq!(
                reach_entries(&pending.drain_messages(Family::IPV4)).len(),
                1
            );
        }

        // non-client source -> rr-client dest: forwarded in RR mode
        #[test]
        fn rr_non_client_forwarded_to_rr_client() {
            let mut em = ExportMap::default();
            let mut pending = crate::peer_tx::PendingTx::new(false);
            let net = nlri("10.0.0.0/24");
            let p = path(1, ibgp_source(PEER));
            let update = change(&net, true, true, None, vec![p]);

            process_nlri_change(
                &update,
                1,
                SELF.parse().unwrap(),
                &mut em,
                &mut pending,
                &ibgp_rr_client_ctx(),
                None,
                Some(CLUSTER_ID),
                None,
                None,
                None,
            );

            assert!(em.was_sent(Family::IPV4, 1));
            assert_eq!(
                reach_entries(&pending.drain_messages(Family::IPV4)).len(),
                1
            );
        }

        // ---- Route Reflector: rr_reflect_attrs via process_nlri_change ----

        fn path_with_attrs(
            pid: u32,
            src: Arc<table::Source>,
            attrs: Arc<packet::PathAttributes>,
        ) -> table::Path {
            table::Path {
                local_path_id: pid,
                source: src,
                nexthop: Some(bgp::Nexthop::V4(Ipv4Addr::new(1, 1, 1, 1))),
                attr: attrs,
            }
        }

        fn drain_first_reach_attrs(
            pending: &mut crate::peer_tx::PendingTx,
        ) -> Arc<packet::PathAttributes> {
            let msgs = pending.drain_messages(Family::IPV4);
            for msg in msgs {
                if let bgp::Message::Update(bgp::Update::Reach { entries, attr, .. }) = msg
                    && !entries.is_empty()
                {
                    return attr;
                }
            }
            panic!("no reach message found");
        }

        // ORIGINATOR_ID is set to source router_id when absent
        #[test]
        fn rr_reflect_sets_originator_id() {
            let mut em = ExportMap::default();
            let mut pending = crate::peer_tx::PendingTx::new(false);
            let net = nlri("10.0.0.0/24");
            // ibgp_source router_id = 10.0.0.1
            let p = path(1, ibgp_source(PEER));
            let update = change(&net, true, true, None, vec![p]);

            process_nlri_change(
                &update,
                1,
                SELF.parse().unwrap(),
                &mut em,
                &mut pending,
                &ibgp_rr_client_ctx(),
                None,
                Some(CLUSTER_ID),
                None,
                None,
                None,
            );

            let attrs = drain_first_reach_attrs(&mut pending);
            let orig = attrs
                .iter()
                .find(|a| a.code() == packet::Attribute::ORIGINATOR_ID)
                .expect("ORIGINATOR_ID must be present after reflection");
            assert_eq!(
                orig.value().unwrap(),
                u32::from(Ipv4Addr::new(10, 0, 0, 1)),
                "ORIGINATOR_ID must equal source router_id"
            );
        }

        // Existing ORIGINATOR_ID is preserved (not overwritten)
        #[test]
        fn rr_reflect_preserves_existing_originator_id() {
            let mut em = ExportMap::default();
            let mut pending = crate::peer_tx::PendingTx::new(false);
            let net = nlri("10.0.0.0/24");
            let orig_id = u32::from(Ipv4Addr::new(9, 9, 9, 9));
            let attrs = Arc::new(packet::PathAttributes::new(vec![
                packet::Attribute::new_with_value(packet::Attribute::ORIGIN, 0).unwrap(),
                packet::Attribute::new_with_value(packet::Attribute::ORIGINATOR_ID, orig_id)
                    .unwrap(),
            ]));
            let src = ibgp_source(PEER);
            let p = path_with_attrs(1, src, attrs);
            let update = change(&net, true, true, None, vec![p]);

            process_nlri_change(
                &update,
                1,
                SELF.parse().unwrap(),
                &mut em,
                &mut pending,
                &ibgp_rr_client_ctx(),
                None,
                Some(CLUSTER_ID),
                None,
                None,
                None,
            );

            let attrs = drain_first_reach_attrs(&mut pending);
            let origs: Vec<_> = attrs
                .iter()
                .filter(|a| a.code() == packet::Attribute::ORIGINATOR_ID)
                .collect();
            assert_eq!(origs.len(), 1, "must have exactly one ORIGINATOR_ID");
            assert_eq!(
                origs[0].value().unwrap(),
                orig_id,
                "existing ORIGINATOR_ID must not be overwritten"
            );
        }

        // Local cluster_id is prepended to CLUSTER_LIST
        #[test]
        fn rr_reflect_prepends_cluster_id_to_cluster_list() {
            let mut em = ExportMap::default();
            let mut pending = crate::peer_tx::PendingTx::new(false);
            let net = nlri("10.0.0.0/24");
            let existing_cid = Ipv4Addr::new(2, 0, 0, 2);
            let cluster_bytes: Vec<u8> = u32::from(existing_cid).to_be_bytes().to_vec();
            let attrs = Arc::new(packet::PathAttributes::new(vec![
                packet::Attribute::new_with_value(packet::Attribute::ORIGIN, 0).unwrap(),
                packet::Attribute::new_with_bin(packet::Attribute::CLUSTER_LIST, cluster_bytes)
                    .unwrap(),
            ]));
            let p = path_with_attrs(1, ibgp_source(PEER), attrs);
            let update = change(&net, true, true, None, vec![p]);

            process_nlri_change(
                &update,
                1,
                SELF.parse().unwrap(),
                &mut em,
                &mut pending,
                &ibgp_rr_client_ctx(),
                None,
                Some(CLUSTER_ID),
                None,
                None,
                None,
            );

            let attrs = drain_first_reach_attrs(&mut pending);
            let cl = attrs
                .iter()
                .find(|a| a.code() == packet::Attribute::CLUSTER_LIST)
                .expect("CLUSTER_LIST must be present");
            let bytes = cl.binary().expect("CLUSTER_LIST must have binary value");
            assert_eq!(bytes.len(), 8, "must contain two 4-byte cluster IDs");
            let first = Ipv4Addr::from(u32::from_be_bytes(bytes[0..4].try_into().unwrap()));
            let second = Ipv4Addr::from(u32::from_be_bytes(bytes[4..8].try_into().unwrap()));
            assert_eq!(first, CLUSTER_ID, "local cluster_id must be prepended");
            assert_eq!(second, existing_cid, "original cluster_id must follow");
        }

        // CLUSTER_LIST is created from scratch (not present in original attrs)
        #[test]
        fn rr_reflect_creates_cluster_list_when_absent() {
            let mut em = ExportMap::default();
            let mut pending = crate::peer_tx::PendingTx::new(false);
            let net = nlri("10.0.0.0/24");
            // path() uses plain attrs (ORIGIN only, no CLUSTER_LIST)
            let p = path(1, ibgp_source(PEER));
            let update = change(&net, true, true, None, vec![p]);

            process_nlri_change(
                &update,
                1,
                SELF.parse().unwrap(),
                &mut em,
                &mut pending,
                &ibgp_rr_client_ctx(),
                None,
                Some(CLUSTER_ID),
                None,
                None,
                None,
            );

            let attrs = drain_first_reach_attrs(&mut pending);
            let cl = attrs
                .iter()
                .find(|a| a.code() == packet::Attribute::CLUSTER_LIST)
                .expect("CLUSTER_LIST must be created when absent");
            let bytes = cl.binary().expect("CLUSTER_LIST must have binary value");
            assert_eq!(bytes.len(), 4, "must contain exactly one cluster ID");
            let cid = Ipv4Addr::from(u32::from_be_bytes(bytes[0..4].try_into().unwrap()));
            assert_eq!(cid, CLUSTER_ID, "sole entry must be local cluster_id");
        }

        // eBGP-learned route forwarded to RR client: no RR attributes added
        #[test]
        fn rr_no_reflection_for_ebgp_route() {
            let mut em = ExportMap::default();
            let mut pending = crate::peer_tx::PendingTx::new(false);
            let net = nlri("10.0.0.0/24");
            // source() has remote_asn=65002, local_asn=65001 → eBGP learned
            let p = path(1, source(PEER));
            let update = change(&net, true, true, None, vec![p]);

            process_nlri_change(
                &update,
                1,
                SELF.parse().unwrap(),
                &mut em,
                &mut pending,
                &ibgp_rr_client_ctx(),
                None,
                Some(CLUSTER_ID),
                None,
                None,
                None,
            );

            let attrs = drain_first_reach_attrs(&mut pending);
            assert!(
                attrs
                    .iter()
                    .all(|a| a.code() != packet::Attribute::ORIGINATOR_ID),
                "eBGP-learned route must not get ORIGINATOR_ID"
            );
            assert!(
                attrs
                    .iter()
                    .all(|a| a.code() != packet::Attribute::CLUSTER_LIST),
                "eBGP-learned route must not get CLUSTER_LIST"
            );
        }

        // RR client source -> RR client dest: forwarded (client-to-client)
        #[test]
        fn rr_client_to_client_forwarded() {
            let mut em = ExportMap::default();
            let mut pending = crate::peer_tx::PendingTx::new(false);
            let net = nlri("10.0.0.0/24");
            let p = path(1, rr_client_source(PEER));
            let update = change(&net, true, true, None, vec![p]);

            process_nlri_change(
                &update,
                1,
                SELF.parse().unwrap(),
                &mut em,
                &mut pending,
                &ibgp_rr_client_ctx(),
                None,
                Some(CLUSTER_ID),
                None,
                None,
                None,
            );

            assert!(em.was_sent(Family::IPV4, 1));
            assert_eq!(
                reach_entries(&pending.drain_messages(Family::IPV4)).len(),
                1
            );
        }

        // ---- RS isolation ----

        fn rs_client_source(addr: &str) -> Arc<table::Source> {
            let ip: IpAddr = addr.parse().unwrap();
            Arc::new(table::Source::new(
                ip,
                IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)),
                65002,
                65001,
                Ipv4Addr::new(10, 0, 0, 1),
                PeerRole::RsClient,
            ))
        }

        fn rs_client_ctx() -> PeerExportContext {
            PeerExportContext {
                role: PeerRole::RsClient,
                local_asn: 65001,
                local_addr: "127.0.0.1".parse().unwrap(),
                link_addr: None,
                confederation_id: 0,
            }
        }

        // RS-client source must not reach a non-RS-client (eBGP) peer.
        #[test]
        fn rs_isolation_suppresses_rs_client_route_to_ebgp_peer() {
            let mut em = ExportMap::default();
            let mut pending = crate::peer_tx::PendingTx::new(false);
            let net = nlri("10.0.0.0/24");
            let p = path(1, rs_client_source(PEER));
            let update = change(&net, true, true, None, vec![p]);

            process_nlri_change(
                &update,
                1,
                SELF.parse().unwrap(),
                &mut em,
                &mut pending,
                &ebgp_ctx(),
                None,
                None,
                None,
                None,
                None,
            );

            assert!(!em.was_sent(Family::IPV4, 1));
            assert_eq!(
                reach_entries(&pending.drain_messages(Family::IPV4)).len(),
                0
            );
        }

        // Non-RS-client (eBGP) source must not reach an RS-client peer.
        #[test]
        fn rs_isolation_suppresses_ebgp_route_to_rs_client_peer() {
            let mut em = ExportMap::default();
            let mut pending = crate::peer_tx::PendingTx::new(false);
            let net = nlri("10.0.0.0/24");
            let p = path(1, source(PEER));
            let update = change(&net, true, true, None, vec![p]);

            process_nlri_change(
                &update,
                1,
                SELF.parse().unwrap(),
                &mut em,
                &mut pending,
                &rs_client_ctx(),
                None,
                None,
                None,
                None,
                None,
            );

            assert!(!em.was_sent(Family::IPV4, 1));
            assert_eq!(
                reach_entries(&pending.drain_messages(Family::IPV4)).len(),
                0
            );
        }

        // RS-client source must be forwarded to another RS-client peer.
        #[test]
        fn rs_isolation_forwards_rs_client_route_to_rs_client_peer() {
            let mut em = ExportMap::default();
            let mut pending = crate::peer_tx::PendingTx::new(false);
            let net = nlri("10.0.0.0/24");
            let p = path(1, rs_client_source(PEER));
            let update = change(&net, true, true, None, vec![p]);

            process_nlri_change(
                &update,
                1,
                SELF.parse().unwrap(),
                &mut em,
                &mut pending,
                &rs_client_ctx(),
                None,
                None,
                None,
                None,
                None,
            );

            assert!(em.was_sent(Family::IPV4, 1));
            assert_eq!(
                reach_entries(&pending.drain_messages(Family::IPV4)).len(),
                1
            );
        }

        // ---- RFC 1997 well-known communities ----

        const NO_EXPORT: u32 = 0xffff_ff01;
        const NO_ADVERTISE: u32 = 0xffff_ff02;
        const NO_EXPORT_SUBCONFED: u32 = 0xffff_ff03;

        fn path_with_communities(
            pid: u32,
            src: Arc<table::Source>,
            communities: &[u32],
        ) -> table::Path {
            let bin: Vec<u8> = communities.iter().flat_map(|c| c.to_be_bytes()).collect();
            path_with_attrs(
                pid,
                src,
                Arc::new(packet::PathAttributes::new(vec![
                    packet::Attribute::new_with_value(packet::Attribute::ORIGIN, 0).unwrap(),
                    packet::Attribute::new_with_bin(packet::Attribute::COMMUNITY, bin).unwrap(),
                ])),
            )
        }

        /// Run process_nlri_change (non-Add-Path) for one path and return
        /// whether it was advertised.
        fn advertised(ctx: &PeerExportContext, p: table::Path) -> bool {
            let mut em = ExportMap::default();
            let mut pending = crate::peer_tx::PendingTx::new(false);
            let net = nlri("10.0.0.0/24");
            let update = change(&net, true, true, None, vec![p]);
            process_nlri_change(
                &update,
                1,
                SELF.parse().unwrap(),
                &mut em,
                &mut pending,
                ctx,
                None,
                None,
                None,
                None,
                None,
            );
            let sent = reach_entries(&pending.drain_messages(Family::IPV4)).len() == 1;
            assert_eq!(sent, em.was_sent(Family::IPV4, 1));
            sent
        }

        #[test]
        fn well_known_community_per_peer_role() {
            // (community, ctx, ctx name, advertised)
            let cases: Vec<(u32, PeerExportContext, &str, bool)> = vec![
                // A community other than the three does not filter anything.
                (0xfde8_0064, ebgp_ctx(), "ebgp", true),
                (0xfde8_0064, ibgp_ctx(), "ibgp", true),
                (0xfde8_0064, confed_ebgp_ctx(), "confed", true),
                // NO_ADVERTISE: no peer gets the route.
                (NO_ADVERTISE, ebgp_ctx(), "ebgp", false),
                (NO_ADVERTISE, ibgp_ctx(), "ibgp", false),
                (NO_ADVERTISE, confed_ebgp_ctx(), "confed", false),
                // NO_EXPORT: stays inside the confederation.
                (NO_EXPORT, ebgp_ctx(), "ebgp", false),
                (NO_EXPORT, ibgp_ctx(), "ibgp", true),
                (NO_EXPORT, confed_ebgp_ctx(), "confed", true),
                // NO_EXPORT_SUBCONFED: stays inside the member AS.
                (NO_EXPORT_SUBCONFED, ebgp_ctx(), "ebgp", false),
                (NO_EXPORT_SUBCONFED, ibgp_ctx(), "ibgp", true),
                (NO_EXPORT_SUBCONFED, confed_ebgp_ctx(), "confed", false),
            ];
            for (community, ctx, name, expected) in cases {
                let p = path_with_communities(1, source(PEER), &[community]);
                assert_eq!(
                    advertised(&ctx, p),
                    expected,
                    "community {community:#010x} to {name} peer"
                );
            }
        }

        #[test]
        fn well_known_community_found_among_others() {
            let p = path_with_communities(1, source(PEER), &[0xfde8_0064, NO_EXPORT]);
            assert!(!advertised(&ebgp_ctx(), p));
        }

        #[test]
        fn well_known_community_not_checked_for_rs_client() {
            // RFC 7947 2.2.4: a route server leaves the communities to its
            // clients.
            let p = path_with_communities(1, rs_client_source(PEER), &[NO_ADVERTISE]);
            assert!(advertised(&rs_client_ctx(), p));
        }

        #[test]
        fn well_known_community_not_checked_for_local_routes() {
            // RFC 1997 defines the communities for received routes.
            for src in [table::Source::local(), table::Source::kernel()] {
                let p = path_with_communities(1, src, &[NO_EXPORT, NO_ADVERTISE]);
                assert!(advertised(&ebgp_ctx(), p));
            }
        }

        #[test]
        fn well_known_community_withdraws_previously_sent_route() {
            // The best path changes to one carrying NO_EXPORT: the route
            // advertised before must be withdrawn.
            let mut em = ExportMap::default();
            em.mark_sent(Family::IPV4, 1, 0);
            let mut pending = crate::peer_tx::PendingTx::new(false);
            let net = nlri("10.0.0.0/24");
            let p = path_with_communities(1, source(PEER), &[NO_EXPORT]);
            let update = change(&net, true, true, None, vec![p]);

            process_nlri_change(
                &update,
                1,
                SELF.parse().unwrap(),
                &mut em,
                &mut pending,
                &ebgp_ctx(),
                None,
                None,
                None,
                None,
                None,
            );

            assert!(!em.was_sent(Family::IPV4, 1));
            let msgs = pending.drain_messages(Family::IPV4);
            assert!(reach_entries(&msgs).is_empty());
            assert_eq!(unreach_entries(&msgs), vec![(net, 0)]);
        }

        #[test]
        fn well_known_community_addpath_skips_suppressed_path() {
            // Add-Path with effective_max = 2 and three paths: the NO_EXPORT
            // path is dropped before the top-N cut, so it does not use a
            // slot. Paths 1 and 3 are sent, and path 2 (sent before) is
            // withdrawn.
            let mut em = ExportMap::new([Family::IPV4]);
            em.mark_sent(Family::IPV4, 1, 2);
            let mut pending = crate::peer_tx::PendingTx::new(true);
            let net = nlri("10.0.0.0/24");
            let src = source(PEER);
            let paths = vec![
                path(1, src.clone()),
                path_with_communities(2, src.clone(), &[NO_EXPORT]),
                path(3, src.clone()),
            ];
            let update = change(&net, true, true, None, paths);

            process_nlri_change(
                &update,
                2,
                SELF.parse().unwrap(),
                &mut em,
                &mut pending,
                &ebgp_ctx(),
                None,
                None,
                None,
                None,
                None,
            );

            assert!(em.contains_path(Family::IPV4, 1, 1));
            assert!(!em.contains_path(Family::IPV4, 1, 2));
            assert!(em.contains_path(Family::IPV4, 1, 3));
            let msgs = pending.drain_messages(Family::IPV4);
            let mut sent: Vec<u32> = reach_entries(&msgs).iter().map(|e| e.1).collect();
            sent.sort();
            assert_eq!(sent, vec![1, 3]);
            assert_eq!(unreach_entries(&msgs), vec![(net, 2)]);
        }

        // ---- LLGR_STALE community on export ----

        fn reach_attrs(msgs: &[bgp::Message]) -> Option<Arc<packet::PathAttributes>> {
            for msg in msgs {
                if let bgp::Message::Update(bgp::Update::Reach { attr, .. }) = msg {
                    return Some(Arc::clone(attr));
                }
            }
            None
        }

        fn has_community(attrs: &[packet::Attribute], val: u32) -> bool {
            attrs
                .iter()
                .find(|a| a.code() == packet::Attribute::COMMUNITY)
                .and_then(|a| a.binary())
                .is_some_and(|bin| {
                    bin.chunks(4)
                        .any(|c| c.try_into().ok().map(u32::from_be_bytes) == Some(val))
                })
        }

        #[test]
        fn llgr_stale_source_adds_llgr_stale_community() {
            const LLGR_STALE: u32 = 0xffff_0006;
            let mut em = ExportMap::default();
            let mut pending = crate::peer_tx::PendingTx::new(false);
            let net = nlri("10.0.0.0/24");
            let src = source(PEER);
            src.mark_llgr_stale();
            let p = path(0, src);
            let update = change(&net, true, false, None, vec![p]);

            process_nlri_change(
                &update,
                1,
                SELF.parse().unwrap(),
                &mut em,
                &mut pending,
                &ebgp_ctx(),
                None,
                None,
                None,
                None,
                None,
            );

            let attrs = reach_attrs(&pending.drain_messages(Family::IPV4)).unwrap();
            assert!(
                has_community(&attrs, LLGR_STALE),
                "LLGR_STALE community missing"
            );
        }

        #[test]
        fn non_llgr_stale_source_does_not_add_llgr_stale_community() {
            const LLGR_STALE: u32 = 0xffff_0006;
            let mut em = ExportMap::default();
            let mut pending = crate::peer_tx::PendingTx::new(false);
            let net = nlri("10.0.0.0/24");
            let p = path(0, source(PEER));
            let update = change(&net, true, false, None, vec![p]);

            process_nlri_change(
                &update,
                1,
                SELF.parse().unwrap(),
                &mut em,
                &mut pending,
                &ebgp_ctx(),
                None,
                None,
                None,
                None,
                None,
            );

            let attrs = reach_attrs(&pending.drain_messages(Family::IPV4)).unwrap();
            assert!(
                !has_community(&attrs, LLGR_STALE),
                "LLGR_STALE community must not appear"
            );
        }
    } // mod process_nlri_change

    fn make_grpc_service() -> GrpcService {
        let (active_conn_tx, _) = mpsc::unbounded_channel();
        GrpcService::new(
            Arc::new(tokio::sync::Notify::new()),
            active_conn_tx,
            make_global(),
            make_tables(),
        )
    }

    fn transport_update_peer(port: u16, passive: bool) -> api::Peer {
        api::Peer {
            conf: Some(api::PeerConf {
                neighbor_address: "127.0.0.1".into(),
                peer_asn: 65001,
                ..Default::default()
            }),
            transport: Some(api::Transport {
                remote_port: port.into(),
                passive_mode: passive,
                ..Default::default()
            }),
            ..Default::default()
        }
    }

    #[tokio::test]
    async fn update_peer_restarts_idle_dial_after_port_change() {
        check_update_peer_restarts_idle_dial(false).await;
    }

    #[tokio::test]
    async fn update_peer_restarts_idle_dial_after_passive_to_active() {
        check_update_peer_restarts_idle_dial(true).await;
    }

    async fn check_update_peer_restarts_idle_dial(initially_passive: bool) {
        // Reserve the old TCP port without listening so the initial active
        // connection fails and remains in the retry loop.
        let old_socket = tokio::net::TcpSocket::new_v4().unwrap();
        old_socket.bind("127.0.0.1:0".parse().unwrap()).unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let initial_port = if initially_passive {
            port
        } else {
            old_socket.local_addr().unwrap().port()
        };
        let (tx, mut rx) = mpsc::unbounded_channel();
        let svc = GrpcService::new(
            Arc::new(tokio::sync::Notify::new()),
            tx,
            make_global(),
            make_tables(),
        );
        svc.add_peer(tonic::Request::new(api::AddPeerRequest {
            peer: Some(transport_update_peer(initial_port, initially_passive)),
        }))
        .await
        .unwrap();
        tokio::task::yield_now().await;
        assert!(rx.try_recv().is_err());

        // Exercise a port-only change and a passive-to-active-only change.
        svc.update_peer(tonic::Request::new(api::UpdatePeerRequest {
            peer: Some(transport_update_peer(port, false)),
            ..Default::default()
        }))
        .await
        .unwrap();
        let (_incoming, _) = tokio::time::timeout(Duration::from_secs(2), listener.accept())
            .await
            .expect("updated idle peer must connect")
            .unwrap();
        let outgoing = tokio::time::timeout(Duration::from_secs(2), rx.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(outgoing.peer_addr().unwrap().port(), port);
    }

    #[tokio::test]
    async fn update_peer_respects_dial_suppression() {
        // An idle passive/admin-down peer must not start dialing. A peer with
        // either session role must wait for its disconnect event to reconnect.
        for (passive, admin_down, session_role) in [
            (true, false, None),
            (false, true, None),
            (false, false, Some(crate::fsm::Role::Active)),
            (false, false, Some(crate::fsm::Role::Passive)),
        ] {
            let svc = make_grpc_service();
            let initial = transport_update_peer(1179, passive);
            let mut params = PeerParams::try_from(&initial).unwrap();
            params.admin_down = admin_down;
            // Do not start an initial dialer; install the session close channel
            // directly when testing the session-disconnect path.
            svc.global.write().await.add_peer(params, None).unwrap();
            let (tx, mut rx) = tokio::sync::oneshot::channel();
            let remote: IpAddr = "127.0.0.1".parse().unwrap();
            {
                let g = svc.global.read().await;
                let ctx = g.peers[&remote].context.lock().unwrap();
                let mut arb = ctx.conn_arbiter.lock().unwrap();
                match session_role {
                    Some(crate::fsm::Role::Active) => arb.active_close_tx = Some(tx),
                    Some(crate::fsm::Role::Passive) => arb.passive_close_tx = Some(tx),
                    None => {}
                }
            }
            svc.update_peer(tonic::Request::new(api::UpdatePeerRequest {
                peer: Some(transport_update_peer(2179, passive)),
                ..Default::default()
            }))
            .await
            .unwrap();
            let g = svc.global.read().await;
            let ctx = g.peers[&remote].context.lock().unwrap();
            assert!(ctx.active_connect_join_handle.is_none());
            if session_role.is_some() {
                assert!(matches!(rx.try_recv(), Ok(CloseReason::SendMessage(_))));
            }
        }
    }

    fn ipv4_path(prefix: &str, prefix_len: u32, nexthop: &str) -> api::Path {
        api::Path {
            nlri: Some(api::Nlri {
                nlri: Some(api::nlri::Nlri::Prefix(api::IpAddressPrefix {
                    prefix_len,
                    prefix: prefix.to_string(),
                })),
            }),
            pattrs: vec![
                api::Attribute {
                    attr: Some(api::attribute::Attr::Origin(api::OriginAttribute {
                        origin: 0,
                    })),
                },
                api::Attribute {
                    attr: Some(api::attribute::Attr::NextHop(api::NextHopAttribute {
                        next_hop: nexthop.to_string(),
                    })),
                },
            ],
            ..Default::default()
        }
    }

    async fn delete_gobgp_path(svc: &GrpcService, uuid: Vec<u8>) -> Result<(), tonic::Status> {
        svc.delete_path(tonic::Request::new(api::DeletePathRequest {
            uuid,
            ..Default::default()
        }))
        .await
        .map(|_| ())
    }

    fn gobgp_binary_path(family: Family) -> api::Path {
        let ipv6 = family.afi() == 2;
        let flowspec = family.safi() == 133;
        let address = if ipv6 {
            "2001:db8::42"
                .parse::<Ipv6Addr>()
                .unwrap()
                .octets()
                .to_vec()
        } else {
            vec![198, 51, 100, 42]
        };
        let mut prefix = vec![if ipv6 { 128 } else { 32 }];
        if flowspec && ipv6 {
            prefix.push(0); // IPv6 FlowSpec prefix offset
        }
        prefix.extend(address);
        let nlri = if flowspec {
            let mut body = vec![1]; // destination prefix
            body.extend(prefix);
            body.extend([3, 0x81, 17, 5, 0x81, 53]); // UDP, destination port 53
            let mut nlri = vec![body.len() as u8];
            nlri.extend(body);
            nlri
        } else {
            prefix
        };
        let mut attrs = vec![vec![0x40, 1, 1, 0]]; // ORIGIN IGP
        if family == Family::IPV4 {
            attrs.push(vec![0x40, 3, 4, 192, 0, 2, 1]);
        } else {
            let nh = if flowspec {
                vec![]
            } else {
                "2001:db8::1".parse::<Ipv6Addr>().unwrap().octets().to_vec()
            };
            let mut mp = vec![0, family.afi() as u8, family.safi(), nh.len() as u8];
            mp.extend(nh);
            mp.push(0); // reserved
            mp.extend(&nlri);
            let mut attr = vec![0x80, 14, mp.len() as u8];
            attr.extend(mp);
            attrs.push(attr);
        }
        if flowspec {
            attrs.push(vec![0xc0, 16, 8, 0x80, 6, 0, 0, 0, 0, 0, 0]); // discard
        }
        attrs.push(vec![0xc0, 8, 4, 0xfd, 0xe8, 0x03, 0x85]); // 65000:901
        api::Path {
            family: Some(convert::family_to_api(family)),
            nlri_binary: nlri,
            pattrs_binary: attrs,
            ..Default::default()
        }
    }

    async fn add_gobgp_path(
        svc: &GrpcService,
        path: api::Path,
    ) -> Result<api::AddPathResponse, tonic::Status> {
        svc.add_path(tonic::Request::new(api::AddPathRequest {
            path: Some(path),
            ..Default::default()
        }))
        .await
        .map(tonic::Response::into_inner)
    }

    #[tokio::test]
    async fn gobgp_compat_binary_announcements_preserve_nlri_attributes_and_nexthop() {
        for family in [
            Family::IPV4,
            Family::IPV6,
            Family::IPV4_FLOWSPEC,
            Family::IPV6_FLOWSPEC,
        ] {
            let svc = make_grpc_service();
            let path = gobgp_binary_path(family);
            let expected_nlri = path.nlri_binary.clone();
            let uuid = add_gobgp_path(&svc, path).await.unwrap().uuid;
            assert_eq!(uuid.len(), 16);
            let paths = svc.tables.collect_loc_rib_paths(family);
            assert_eq!(paths.len(), 1);
            assert_eq!(paths[0].net.encode_to_bytes(), expected_nlri);
            let attrs = &paths[0].new_best().unwrap().attr;
            assert!(attrs.iter().any(|a| a.code() == bgp::Attribute::COMMUNITY
                && a.binary().unwrap() == &[0xfd, 0xe8, 0x03, 0x85]));
            if family.safi() == 133 {
                assert!(paths[0].new_best().unwrap().nexthop.is_none());
                assert!(
                    attrs
                        .iter()
                        .any(|a| a.code() == bgp::Attribute::EXTENDED_COMMUNITY
                            && a.binary().unwrap() == &[0x80, 6, 0, 0, 0, 0, 0, 0])
                );
            } else {
                let expected = if family == Family::IPV4 {
                    "192.0.2.1"
                } else {
                    "2001:db8::1"
                };
                assert_eq!(
                    paths[0]
                        .new_best()
                        .unwrap()
                        .nexthop
                        .unwrap()
                        .addr()
                        .to_string(),
                    expected
                );
            }
        }
    }

    #[tokio::test]
    async fn gobgp_compat_mp_reach_family_must_match_path() {
        for (family, mp_family) in [
            (Family::IPV6, Family::IPV4),
            (Family::IPV6, Family::IPV6_MC),
            (Family::IPV6_FLOWSPEC, Family::IPV4_FLOWSPEC),
        ] {
            for binary in [false, true] {
                // A matching attribute must still be accepted, including a
                // FlowSpec MP_REACH with no next hop.
                for matches in [true, false] {
                    let svc = make_grpc_service();
                    let mut path = gobgp_binary_path(family);
                    let attr_family = if matches { family } else { mp_family };
                    if binary {
                        let mp = &mut path.pattrs_binary[1];
                        mp[3..5].copy_from_slice(&attr_family.afi().to_be_bytes());
                        mp[5] = attr_family.safi();
                    } else {
                        path.nlri = Some(convert::nlri_to_api(
                            &packet::Nlri::decode_from_bytes(family, &path.nlri_binary).unwrap(),
                        ));
                        path.nlri_binary.clear();
                        path.pattrs_binary.clear();
                        path.pattrs = vec![api::Attribute {
                            attr: Some(api::attribute::Attr::MpReach(api::MpReachNlriAttribute {
                                family: Some(convert::family_to_api(attr_family)),
                                next_hops: if family == Family::IPV6_FLOWSPEC {
                                    vec![]
                                } else {
                                    vec!["2001:db8::1".into()]
                                },
                                nlris: vec![],
                            })),
                        }];
                    }
                    let result = add_gobgp_path(&svc, path).await;
                    let paths = svc.tables.collect_loc_rib_paths(family);
                    if matches {
                        result.unwrap();
                        assert_eq!(paths.len(), 1);
                    } else {
                        let status = result.unwrap_err();
                        assert_eq!(
                            status.code(),
                            tonic::Code::InvalidArgument,
                            "path {family:?}, MP_REACH {mp_family:?}, binary {binary}",
                        );
                        assert!(
                            status.message().contains("does not match path family"),
                            "{}",
                            status.message()
                        );
                        assert!(paths.is_empty());
                    }
                }
            }
        }
    }

    #[tokio::test]
    async fn gobgp_compat_flowspec_mp_reach_nexthop_is_ignored() {
        // RFC 8955 Section 4: the FlowSpec next hop "MUST be ignored", for
        // any length, as the wire decoder does.
        let family = Family::IPV6_FLOWSPEC;
        for nh_len in [4, 7, 16, 24] {
            let svc = make_grpc_service();
            let mut path = gobgp_binary_path(family);
            let old = &path.pattrs_binary[1];
            // [flags, type, len] [AFI:2][SAFI:1][NH_LEN:1=0][reserved:1][NLRI]
            let nlri = old[8..].to_vec();
            let mut mp = vec![0, family.afi() as u8, family.safi(), nh_len as u8];
            mp.extend(vec![1; nh_len]);
            mp.push(0);
            mp.extend(nlri);
            let mut attr = vec![0x80, 14, mp.len() as u8];
            attr.extend(mp);
            path.pattrs_binary[1] = attr;
            add_gobgp_path(&svc, path).await.unwrap();
            let paths = svc.tables.collect_loc_rib_paths(family);
            assert_eq!(paths.len(), 1, "next-hop length {nh_len}");
            assert_eq!(paths[0].new_best().unwrap().nexthop, None);
        }
    }

    #[tokio::test]
    async fn gobgp_compat_mp_reach_truncated_header_is_rejected() {
        // Even FlowSpec's zero-length next hop needs the reserved byte.
        for body in [
            vec![],
            vec![0],
            vec![0, 2],
            vec![0, 2, 133],
            vec![0, 2, 133, 0],
            vec![0, 2, 133, 16, 0],
        ] {
            let svc = make_grpc_service();
            let mut path = gobgp_binary_path(Family::IPV6_FLOWSPEC);
            let mut attr = vec![0x80, 14, body.len() as u8];
            attr.extend(body);
            path.pattrs_binary[1] = attr;
            assert_eq!(
                add_gobgp_path(&svc, path).await.unwrap_err().code(),
                tonic::Code::InvalidArgument,
            );
            assert!(
                svc.tables
                    .collect_loc_rib_paths(Family::IPV6_FLOWSPEC)
                    .is_empty()
            );
        }
    }

    fn vpn_mp_reach_path(family: Family, next_hop: &str) -> api::Path {
        let nlri = api::Nlri {
            nlri: Some(api::nlri::Nlri::LabeledVpnIpPrefix(
                api::LabeledVpnipAddressPrefix {
                    labels: vec![100],
                    rd: make_vrf_req("blue", 65000, 1, 65000, 1).vrf.unwrap().rd,
                    prefix_len: if family == Family::IPV4_VPN { 24 } else { 48 },
                    prefix: if family == Family::IPV4_VPN {
                        "198.51.100.0"
                    } else {
                        "2001:db8::"
                    }
                    .into(),
                },
            )),
        };
        api::Path {
            family: Some(convert::family_to_api(family)),
            nlri: Some(nlri.clone()),
            identifier: 7,
            pattrs: vec![api::Attribute {
                attr: Some(api::attribute::Attr::MpReach(api::MpReachNlriAttribute {
                    family: Some(convert::family_to_api(family)),
                    next_hops: vec![next_hop.into()],
                    nlris: vec![nlri],
                })),
            }],
            ..Default::default()
        }
    }

    #[tokio::test]
    async fn gobgp_compat_vpn_mp_reach_preserves_nexthop() {
        for family in [Family::IPV4_VPN, Family::IPV6_VPN] {
            for (next_hop, expected) in [
                ("192.0.2.1", bgp::Nexthop::V4("192.0.2.1".parse().unwrap())),
                (
                    "2001:db8::1",
                    bgp::Nexthop::V6("2001:db8::1".parse().unwrap()),
                ),
                (
                    "::ffff:192.0.2.1",
                    bgp::Nexthop::V4("192.0.2.1".parse().unwrap()),
                ),
            ] {
                for binary in [true, false] {
                    let svc = make_grpc_service();
                    let mut path = vpn_mp_reach_path(family, next_hop);
                    let net = convert::net_from_api(path.nlri.clone().unwrap(), family).unwrap();
                    let address: IpAddr = next_hop.parse().unwrap();
                    let nh = match address {
                        IpAddr::V4(v4) if family == Family::IPV6_VPN => {
                            v4.to_ipv6_mapped().octets().to_vec()
                        }
                        IpAddr::V4(v4) => v4.octets().to_vec(),
                        IpAddr::V6(v6) => v6.octets().to_vec(),
                    };
                    if binary {
                        // GoBGP's wire format: one zero RD before the IP next hop.
                        let mut body = family.afi().to_be_bytes().to_vec();
                        body.extend([family.safi(), (8 + nh.len()) as u8]);
                        body.extend([0; 8]);
                        body.extend(nh);
                        body.push(0);
                        body.extend(net.encode_to_bytes());
                        let mut attr = vec![0x80, 14, body.len() as u8];
                        attr.extend(body);
                        path.nlri = None;
                        path.nlri_binary = net.encode_to_bytes();
                        path.pattrs.clear();
                        path.pattrs_binary = vec![attr];
                    }
                    add_gobgp_path(&svc, path).await.unwrap();
                    let paths = svc.tables.collect_loc_rib_paths(family);
                    assert_eq!(paths.len(), 1);
                    assert_eq!(paths[0].net, net);
                    assert_eq!(paths[0].new_best().unwrap().nexthop, Some(expected));

                    // Both ListPath representations must be usable as AddPath input.
                    for only_binary in [false, true] {
                        let mut stream = svc
                            .list_path(tonic::Request::new(api::ListPathRequest {
                                table_type: api::TableType::Global as i32,
                                family: Some(convert::family_to_api(family)),
                                enable_only_binary: only_binary,
                                ..Default::default()
                            }))
                            .await
                            .unwrap()
                            .into_inner();
                        let listed = stream.next().await.unwrap().unwrap().destination.unwrap();
                        assert_eq!(listed.paths.len(), 1);
                        assert_eq!(listed.paths[0].identifier, 7);
                        let copy = make_grpc_service();
                        add_gobgp_path(&copy, listed.paths[0].clone())
                            .await
                            .unwrap();
                        let copied = copy.tables.collect_loc_rib_paths(family);
                        assert_eq!(copied[0].net, net);
                        assert_eq!(copied[0].new_best().unwrap().nexthop, Some(expected));
                    }
                }
            }
        }
    }

    #[tokio::test]
    async fn gobgp_compat_vpn_mp_reach_rejects_missing_rd_or_address() {
        for family in [Family::IPV4_VPN, Family::IPV6_VPN] {
            // Raw IP lengths (4/16/32) must not be accepted without the RD;
            // zero bytes or an RD alone are not a next-hop address either.
            // 40 bytes (one RD before global + link-local) is not the RFC 4659
            // Section 3.2.1.1 form, which puts an RD before each address.
            for nh_len in [0, 4, 8, 16, 32, 40] {
                let svc = make_grpc_service();
                let mut path = vpn_mp_reach_path(family, "2001:db8::1");
                let mut body = family.afi().to_be_bytes().to_vec();
                body.extend([family.safi(), nh_len]);
                body.extend(vec![0; nh_len as usize]);
                body.push(0);
                let mut attr = vec![0x80, 14, body.len() as u8];
                attr.extend(body);
                path.pattrs_binary = vec![attr];
                assert_eq!(
                    add_gobgp_path(&svc, path).await.unwrap_err().code(),
                    tonic::Code::InvalidArgument,
                    "family {family:?}, next-hop length {nh_len}",
                );
                assert!(svc.tables.collect_loc_rib_paths(family).is_empty());
            }
        }
    }

    #[tokio::test]
    async fn gobgp_compat_vpnv6_link_local_mp_reach_round_trips() {
        // RFC 4659 Section 3.2.1.1: RD + global, then RD + link-local.
        let global: Ipv6Addr = "2001:db8::1".parse().unwrap();
        let ll: Ipv6Addr = "fe80::1".parse().unwrap();
        let expected = bgp::Nexthop::V6LinkLocal(global, ll);
        let family = Family::IPV6_VPN;
        let svc = make_grpc_service();
        let mut path = vpn_mp_reach_path(family, "2001:db8::1");
        let mut body = family.afi().to_be_bytes().to_vec();
        body.extend([family.safi(), 48]);
        body.extend([0; 8]);
        body.extend(global.octets());
        body.extend([0; 8]);
        body.extend(ll.octets());
        body.push(0);
        let mut attr = vec![0x80, 14, body.len() as u8];
        attr.extend(body);
        path.pattrs.clear();
        path.pattrs_binary = vec![attr];
        add_gobgp_path(&svc, path).await.unwrap();
        let paths = svc.tables.collect_loc_rib_paths(family);
        assert_eq!(paths[0].new_best().unwrap().nexthop, Some(expected));

        // ListPath binary output uses the same form and can be added again.
        let mut stream = svc
            .list_path(tonic::Request::new(api::ListPathRequest {
                table_type: api::TableType::Global as i32,
                family: Some(convert::family_to_api(family)),
                enable_only_binary: true,
                ..Default::default()
            }))
            .await
            .unwrap()
            .into_inner();
        let listed = stream.next().await.unwrap().unwrap().destination.unwrap();
        let mp_reach = listed.paths[0]
            .pattrs_binary
            .iter()
            .find(|a| a[1] == bgp::Attribute::MP_REACH)
            .unwrap();
        assert_eq!(mp_reach[6], 48);
        let copy = make_grpc_service();
        add_gobgp_path(&copy, listed.paths[0].clone())
            .await
            .unwrap();
        let copied = copy.tables.collect_loc_rib_paths(family);
        assert_eq!(copied[0].new_best().unwrap().nexthop, Some(expected));
    }

    #[tokio::test]
    async fn gobgp_compat_binary_fields_take_precedence_over_structured_fields() {
        let svc = make_grpc_service();
        let mut path = gobgp_binary_path(Family::IPV4);
        let structured = ipv4_path("10.0.0.0", 24, "10.0.0.1");
        path.nlri = structured.nlri;
        path.pattrs = structured.pattrs;
        add_gobgp_path(&svc, path).await.unwrap();
        let paths = svc.tables.collect_loc_rib_paths(Family::IPV4);
        assert_eq!(paths[0].net.to_string(), "198.51.100.42/32");
        assert_eq!(
            paths[0]
                .new_best()
                .unwrap()
                .nexthop
                .unwrap()
                .addr()
                .to_string(),
            "192.0.2.1"
        );
    }

    #[tokio::test]
    async fn gobgp_compat_binary_extended_length_attributes_are_accepted() {
        let svc = make_grpc_service();
        let mut path = gobgp_binary_path(Family::IPV4);
        let communities = [0xfd, 0xe8, 0x03, 0x85].repeat(70);
        let mut attr = vec![0xd0, 8, 1, 24]; // extended length: 280 bytes
        attr.extend(&communities);
        *path.pattrs_binary.last_mut().unwrap() = attr;
        add_gobgp_path(&svc, path).await.unwrap();
        let paths = svc.tables.collect_loc_rib_paths(Family::IPV4);
        let attrs = &paths[0].new_best().unwrap().attr;
        assert_eq!(
            attrs
                .iter()
                .find(|a| a.code() == 8)
                .unwrap()
                .binary()
                .unwrap(),
            &communities
        );
    }

    #[tokio::test]
    async fn gobgp_compat_invalid_binary_attribute_flags_do_not_install_routes() {
        for (family, index, flags) in [
            (Family::IPV4, 0, 0xe0), // ORIGIN: Optional must be clear
            (Family::IPV4, 0, 0x00), // ORIGIN: Transitive must be set
            (Family::IPV6, 1, 0xc0), // MP_REACH: Transitive must be clear
            (Family::IPV6, 1, 0x00), // MP_REACH: Optional must be set
            (Family::IPV4, 2, 0x80), // COMMUNITY: Transitive must be set
            (Family::IPV4, 2, 0x40), // COMMUNITY: Optional must be set
            (Family::IPV4, 0, 0x60), // ORIGIN: Partial must be clear
            (Family::IPV6, 1, 0xa0), // MP_REACH: Partial must be clear
        ] {
            let svc = make_grpc_service();
            let mut path = gobgp_binary_path(family);
            path.pattrs_binary[index][0] = flags;
            assert_eq!(
                add_gobgp_path(&svc, path).await.unwrap_err().code(),
                tonic::Code::InvalidArgument,
                "family {family:?}, attribute {index}, flags {flags:#x}"
            );
            assert!(svc.tables.collect_loc_rib_paths(family).is_empty());
        }
    }

    #[tokio::test]
    async fn gobgp_compat_binary_unknown_attribute_flags() {
        for (flags, accepted) in [
            (0x40, false), // well-known
            (0x50, false), // well-known, Extended Length
            (0x80, true),  // optional non-transitive
            (0xa0, false), // optional non-transitive, Partial
            (0xc0, true),  // optional transitive
            (0xe0, true),  // optional transitive, Partial
        ] {
            let svc = make_grpc_service();
            let mut path = gobgp_binary_path(Family::IPV4);
            let attr = if flags & 0x10 != 0 {
                vec![flags, 99, 0, 1, 0]
            } else {
                vec![flags, 99, 1, 0]
            };
            path.pattrs_binary.push(attr);
            let result = add_gobgp_path(&svc, path).await;
            let paths = svc.tables.collect_loc_rib_paths(Family::IPV4);
            if accepted {
                result.unwrap();
                let unknown = paths[0]
                    .new_best()
                    .unwrap()
                    .attr
                    .iter()
                    .find(|a| a.code() == 99)
                    .unwrap();
                assert_eq!(unknown.flags(), flags, "flags {flags:#x}");
            } else {
                assert_eq!(
                    result.unwrap_err().code(),
                    tonic::Code::InvalidArgument,
                    "flags {flags:#x}"
                );
                assert!(paths.is_empty(), "flags {flags:#x}");
            }
        }
    }

    #[tokio::test]
    async fn gobgp_compat_binary_partial_community_is_accepted() {
        let svc = make_grpc_service();
        let mut path = gobgp_binary_path(Family::IPV4);
        path.pattrs_binary[2][0] = 0xe0; // Optional, Transitive, Partial
        add_gobgp_path(&svc, path).await.unwrap();
        let paths = svc.tables.collect_loc_rib_paths(Family::IPV4);
        let community = paths[0]
            .new_best()
            .unwrap()
            .attr
            .iter()
            .find(|a| a.code() == bgp::Attribute::COMMUNITY)
            .unwrap();
        assert_eq!(community.flags(), 0xe0);
    }

    #[tokio::test]
    async fn gobgp_compat_malformed_binary_requests_do_not_install_routes() {
        let valid = gobgp_binary_path(Family::IPV4);
        let mut bad_paths = vec![];
        for nlri in [vec![33, 1, 2, 3, 4, 5], vec![32, 1], vec![0, 0]] {
            bad_paths.push(api::Path {
                nlri_binary: nlri,
                ..valid.clone()
            });
        }
        for attr in [
            vec![0x40],
            vec![0x40, 1, 2, 0],
            vec![0x40, 1, 1, 3],
            vec![0xc0, 8, 3, 1, 2, 3],
            vec![0x40, 3, 1, 1],
            vec![0x80, 14, 1, 0],
        ] {
            bad_paths.push(api::Path {
                pattrs_binary: vec![attr],
                ..valid.clone()
            });
        }
        let mut duplicate = valid.clone();
        duplicate
            .pattrs_binary
            .push(duplicate.pattrs_binary[0].clone());
        bad_paths.push(duplicate);
        for path in bad_paths {
            let svc = make_grpc_service();
            assert_eq!(
                add_gobgp_path(&svc, path).await.unwrap_err().code(),
                tonic::Code::InvalidArgument
            );
            assert!(svc.tables.collect_loc_rib_paths(Family::IPV4).is_empty());
        }
    }

    #[tokio::test]
    async fn gobgp_compat_legacy_withdraw_and_uuid_delete_work_for_unicast_and_flowspec() {
        for family in [
            Family::IPV4,
            Family::IPV6,
            Family::IPV4_FLOWSPEC,
            Family::IPV6_FLOWSPEC,
        ] {
            let svc = make_grpc_service();
            let path = gobgp_binary_path(family);
            let old_uuid = add_gobgp_path(&svc, path.clone()).await.unwrap().uuid;
            let withdrawal = api::Path {
                is_withdraw: true,
                ..path.clone()
            };
            assert!(
                add_gobgp_path(&svc, withdrawal.clone())
                    .await
                    .unwrap()
                    .uuid
                    .is_empty()
            );
            assert!(svc.tables.collect_loc_rib_paths(family).is_empty());
            // Withdrawing an absent path is idempotent.
            assert!(
                add_gobgp_path(&svc, withdrawal)
                    .await
                    .unwrap()
                    .uuid
                    .is_empty()
            );
            let new_uuid = add_gobgp_path(&svc, path).await.unwrap().uuid;
            assert_eq!(
                delete_gobgp_path(&svc, old_uuid).await.unwrap_err().code(),
                tonic::Code::NotFound
            );
            assert_eq!(svc.tables.collect_loc_rib_paths(family).len(), 1);
            delete_gobgp_path(&svc, new_uuid).await.unwrap();
            assert!(svc.tables.collect_loc_rib_paths(family).is_empty());
        }
    }

    #[tokio::test]
    async fn gobgp_compat_legacy_withdraw_is_scoped_to_local_source_prefix_and_path_id() {
        let svc = make_grpc_service();
        let path = gobgp_binary_path(Family::IPV4);
        let nlri = packet::Nlri::decode_from_bytes(Family::IPV4, &path.nlri_binary).unwrap();
        let peer = Arc::new(table::Source::new(
            "192.0.2.2".parse().unwrap(),
            "192.0.2.1".parse().unwrap(),
            65002,
            65001,
            "192.0.2.2".parse().unwrap(),
            table::PeerRole::Ebgp,
        ));
        svc.tables.insert_route(
            peer.clone(),
            Family::IPV4,
            packet::PathNlri::new(nlri),
            Some(bgp::Nexthop::V4("192.0.2.2".parse().unwrap())),
            Arc::new(packet::PathAttributes::new(vec![
                packet::Attribute::empty_as_path(),
            ])),
            None,
            0,
        );
        add_gobgp_path(&svc, path.clone()).await.unwrap();
        let other_id_uuid = add_gobgp_path(
            &svc,
            api::Path {
                identifier: 7,
                ..path.clone()
            },
        )
        .await
        .unwrap()
        .uuid;
        let other_prefix_uuid = add_gobgp_path(&svc, ipv4_path("10.0.0.0", 24, "192.0.2.1"))
            .await
            .unwrap()
            .uuid;
        add_gobgp_path(
            &svc,
            api::Path {
                is_withdraw: true,
                ..path
            },
        )
        .await
        .unwrap();
        let paths = svc.tables.collect_loc_rib_paths(Family::IPV4);
        assert_eq!(paths.len(), 2);
        let target = paths
            .iter()
            .find(|p| p.net.to_string() == "198.51.100.42/32")
            .unwrap();
        assert_eq!(target.current_paths.len(), 2); // remote + local path ID 7
        assert!(
            target
                .current_paths
                .iter()
                .any(|p| Arc::ptr_eq(&p.source, &peer))
        );
        delete_gobgp_path(&svc, other_id_uuid).await.unwrap();
        delete_gobgp_path(&svc, other_prefix_uuid).await.unwrap();
        let remaining = svc.tables.collect_loc_rib_paths(Family::IPV4);
        assert_eq!(remaining.len(), 1);
        assert_eq!(remaining[0].current_paths.len(), 1);
        assert!(Arc::ptr_eq(&remaining[0].current_paths[0].source, &peer));
    }

    #[tokio::test]
    async fn gobgp_compat_structured_legacy_withdraw_needs_only_nlri() {
        let svc = make_grpc_service();
        let mut path = ipv4_path("10.0.0.0", 24, "192.0.2.1");
        add_gobgp_path(&svc, path.clone()).await.unwrap();
        path.is_withdraw = true;
        path.pattrs.clear();
        add_gobgp_path(&svc, path).await.unwrap();
        assert!(svc.tables.collect_loc_rib_paths(Family::IPV4).is_empty());
    }

    async fn assert_list_path_backpressure(
        svc: &GrpcService,
        request: api::ListPathRequest,
        source: &Arc<table::Source>,
        destinations: usize,
    ) {
        let baseline = Arc::strong_count(source);
        let stream = svc
            .list_path(tonic::Request::new(request))
            .await
            .unwrap()
            .into_inner();
        // Each unconverted snapshot path holds one source reference. Count
        // those references to detect eager conversion without allocator tests.
        assert_eq!(Arc::strong_count(source), baseline + destinations);
        tokio::time::timeout(Duration::from_secs(2), async {
            loop {
                let remaining = Arc::strong_count(source) - baseline;
                if remaining <= destinations - 1024 {
                    // The queue holds 1024 responses, with at most one more
                    // converted response waiting for the consumer.
                    assert!(remaining >= destinations - 1025);
                    break;
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        drop(stream);
        tokio::time::timeout(Duration::from_secs(2), async {
            while Arc::strong_count(source) != baseline {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
    }

    fn insert_list_path_test_routes(
        svc: &GrpcService,
        destinations: u32,
        paths_per_destination: u32,
    ) -> Arc<table::Source> {
        let source = Arc::new(table::Source::new(
            "10.0.0.2".parse().unwrap(),
            "10.0.0.1".parse().unwrap(),
            65002,
            65001,
            Ipv4Addr::new(10, 0, 0, 2),
            PeerRole::Ebgp,
        ));
        let attr = Arc::new(packet::PathAttributes::new(vec![
            packet::Attribute::new_with_value(packet::Attribute::ORIGIN, 0).unwrap(),
        ]));
        for i in 0..destinations {
            for path_id in 0..paths_per_destination {
                svc.tables.insert_route(
                    source.clone(),
                    Family::IPV4,
                    packet::PathNlri {
                        nlri: format!("{}/32", Ipv4Addr::from(0xc6120000 + i))
                            .parse()
                            .unwrap(),
                        path_id,
                    },
                    Some(bgp::Nexthop::V4("192.0.2.1".parse().unwrap())),
                    attr.clone(),
                    None,
                    0,
                );
            }
        }
        source
    }

    #[tokio::test]
    async fn list_path_conversion_obeys_backpressure_and_cancellation() {
        let svc = make_grpc_service();
        let source = insert_list_path_test_routes(&svc, 2048, 1);
        for table_type in [
            api::TableType::Global,
            api::TableType::Local,
            api::TableType::AdjIn,
        ] {
            for (only_binary, attribute_binary) in [(false, false), (false, true), (true, true)] {
                assert_list_path_backpressure(
                    &svc,
                    api::ListPathRequest {
                        table_type: table_type as i32,
                        name: if table_type == api::TableType::AdjIn {
                            source.remote_addr.to_string()
                        } else {
                            String::new()
                        },
                        enable_only_binary: only_binary,
                        enable_attribute_binary: attribute_binary,
                        ..Default::default()
                    },
                    &source,
                    2048,
                )
                .await;
            }
        }
    }

    #[tokio::test]
    async fn list_path_stream_preserves_whole_destination_batch_limits() {
        let svc = make_grpc_service();
        let source = insert_list_path_test_routes(&svc, 3, 2);
        for (batch_size, expected_paths) in [(0, 6), (1, 0), (2, 2), (3, 2), (4, 4), (7, 6)] {
            let mut stream = svc
                .list_path(tonic::Request::new(api::ListPathRequest {
                    table_type: api::TableType::AdjIn as i32,
                    name: source.remote_addr.to_string(),
                    batch_size,
                    ..Default::default()
                }))
                .await
                .unwrap()
                .into_inner();
            let mut paths = 0;
            while let Some(response) = stream.next().await {
                let destination = response.unwrap().destination.unwrap();
                assert_eq!(destination.paths.len(), 2);
                paths += destination.paths.len();
            }
            assert_eq!(paths, expected_paths);
        }
    }

    #[tokio::test]
    async fn list_path_adj_in_restores_structured_and_binary_nexthops() {
        let svc = make_grpc_service();
        let peer: IpAddr = "10.0.0.2".parse().unwrap();
        let source = Arc::new(table::Source::new(
            peer,
            "10.0.0.1".parse().unwrap(),
            65002,
            65001,
            Ipv4Addr::new(10, 0, 0, 2),
            PeerRole::Ebgp,
        ));
        let cases = [
            (Family::IPV4, "198.51.100.0/24", "192.0.2.1"),
            (Family::IPV6, "2001:db8:1::/48", "2001:db8::1"),
        ];
        for (family, prefix, nexthop) in cases {
            let net: packet::Nlri = prefix.parse().unwrap();
            let nh = if family == Family::IPV4 {
                bgp::Nexthop::V4(nexthop.parse().unwrap())
            } else {
                bgp::Nexthop::V6(nexthop.parse().unwrap())
            };
            assert!(!svc.tables.insert_route(
                source.clone(),
                family,
                packet::PathNlri {
                    nlri: net.clone(),
                    path_id: 0,
                },
                Some(nh),
                Arc::new(packet::PathAttributes::new(vec![
                    packet::Attribute::new_with_value(packet::Attribute::ORIGIN, 0).unwrap(),
                ])),
                None,
                0,
            ));

            let request = api::ListPathRequest {
                table_type: api::TableType::AdjIn as i32,
                name: peer.to_string(),
                family: Some(convert::family_to_api(family)),
                enable_nlri_binary: true,
                enable_attribute_binary: true,
                ..Default::default()
            };
            let mut stream = svc
                .list_path(tonic::Request::new(request.clone()))
                .await
                .unwrap()
                .into_inner();
            let destination = stream.next().await.unwrap().unwrap().destination.unwrap();
            assert!(stream.next().await.is_none());
            let path = &destination.paths[0];
            assert_eq!(path.nlri_binary, net.encode_to_bytes());
            assert!(path.nlri.is_some());
            if family == Family::IPV4 {
                assert!(path.pattrs.iter().any(|a| matches!(
                    &a.attr,
                    Some(api::attribute::Attr::NextHop(nh)) if nh.next_hop == nexthop
                )));
                let mut expected = vec![0x40, packet::Attribute::NEXTHOP, 4];
                expected.extend(nexthop.parse::<Ipv4Addr>().unwrap().octets());
                assert!(path.pattrs_binary.contains(&expected));
            } else {
                assert!(path.pattrs.iter().any(|a| matches!(
                    &a.attr,
                    Some(api::attribute::Attr::MpReach(mp))
                        if mp.next_hops == [nexthop] && mp.nlris.len() == 1
                )));
                assert!(path.pattrs_binary.iter().any(|bytes| {
                    bytes.starts_with(&[0x80, packet::Attribute::MP_REACH])
                        && bytes.get(3..7) == Some(&[0, 2, 1, 16][..])
                        && bytes.get(7..23)
                            == Some(&nexthop.parse::<Ipv6Addr>().unwrap().octets()[..])
                }));
            }

            let mut only_binary = request;
            only_binary.enable_nlri_binary = false;
            only_binary.enable_attribute_binary = false;
            only_binary.enable_only_binary = true;
            let mut stream = svc
                .list_path(tonic::Request::new(only_binary))
                .await
                .unwrap()
                .into_inner();
            let path = &stream
                .next()
                .await
                .unwrap()
                .unwrap()
                .destination
                .unwrap()
                .paths[0];
            assert!(path.nlri.is_none());
            assert!(path.pattrs.is_empty());
            assert_eq!(path.nlri_binary, net.encode_to_bytes());
            assert!(!path.pattrs_binary.is_empty());
        }
    }

    #[tokio::test]
    async fn add_path_inserts_route() {
        let svc = make_grpc_service();
        let req = tonic::Request::new(api::AddPathRequest {
            path: Some(ipv4_path("10.1.0.0", 24, "10.0.0.1")),
            ..Default::default()
        });
        svc.add_path(req).await.unwrap();
        let t = svc.tables.shards[0].lock().unwrap();
        assert_eq!(t.rtable.collect_loc_rib_paths(&Family::IPV4).len(), 1);
    }

    #[tokio::test]
    async fn delete_path_removes_route() {
        let svc = make_grpc_service();

        let add_req = tonic::Request::new(api::AddPathRequest {
            path: Some(ipv4_path("10.2.0.0", 24, "10.0.0.1")),
            ..Default::default()
        });
        let uuid = svc.add_path(add_req).await.unwrap().into_inner().uuid;
        {
            let t = svc.tables.shards[0].lock().unwrap();
            assert_eq!(t.rtable.collect_loc_rib_paths(&Family::IPV4).len(), 1);
        }

        let del_req = tonic::Request::new(api::DeletePathRequest {
            uuid,
            ..Default::default()
        });
        svc.delete_path(del_req).await.unwrap();
        let t = svc.tables.shards[0].lock().unwrap();
        assert!(t.rtable.collect_loc_rib_paths(&Family::IPV4).is_empty());
    }

    fn loc_rib_len(svc: &GrpcService, family: Family) -> usize {
        svc.tables
            .shards
            .iter()
            .map(|t| {
                t.lock()
                    .unwrap()
                    .rtable
                    .collect_loc_rib_paths(&family)
                    .len()
            })
            .sum()
    }

    fn add_path_stream_req(paths: Vec<api::Path>) -> api::AddPathStreamRequest {
        api::AddPathStreamRequest {
            table_type: api::TableType::Global as i32,
            paths,
            ..Default::default()
        }
    }

    #[tokio::test]
    async fn add_path_stream_honors_withdraw() {
        let svc = make_grpc_service();
        let path = ipv4_path("10.1.0.0", 24, "10.0.0.1");
        svc.add_path_stream_request(add_path_stream_req(vec![path.clone()]))
            .await
            .unwrap();
        assert_eq!(loc_rib_len(&svc, Family::IPV4), 1);

        let withdraw = api::Path {
            is_withdraw: true,
            ..path
        };
        svc.add_path_stream_request(add_path_stream_req(vec![withdraw]))
            .await
            .unwrap();
        assert_eq!(loc_rib_len(&svc, Family::IPV4), 0);
    }

    #[tokio::test]
    async fn add_path_stream_withdraw_invalidates_uuid() {
        let svc = make_grpc_service();
        let path = ipv4_path("10.1.0.0", 24, "10.0.0.1");
        let uuid = svc
            .add_path(tonic::Request::new(api::AddPathRequest {
                path: Some(path.clone()),
                ..Default::default()
            }))
            .await
            .unwrap()
            .into_inner()
            .uuid;
        let withdraw = api::Path {
            is_withdraw: true,
            ..path
        };
        svc.add_path_stream_request(add_path_stream_req(vec![withdraw]))
            .await
            .unwrap();
        let err = delete_gobgp_path(&svc, uuid).await.unwrap_err();
        assert_eq!(err.code(), tonic::Code::NotFound);
    }

    #[tokio::test]
    async fn add_path_stream_vrf() {
        let svc = make_grpc_service();
        svc.add_vrf(tonic::Request::new(make_vrf_req(
            "vrf1", 65000, 100, 65000, 100,
        )))
        .await
        .unwrap();
        let req = api::AddPathStreamRequest {
            table_type: api::TableType::Vrf as i32,
            vrf_id: "vrf1".to_string(),
            paths: vec![ipv4_path("10.1.0.0", 24, "10.0.0.1")],
        };
        svc.add_path_stream_request(req.clone()).await.unwrap();
        assert_eq!(loc_rib_len(&svc, Family::IPV4_VPN), 1);
        assert_eq!(loc_rib_len(&svc, Family::IPV4), 0);

        let err = svc
            .add_path_stream_request(api::AddPathStreamRequest {
                vrf_id: "nonexistent".to_string(),
                ..req
            })
            .await
            .unwrap_err();
        assert_eq!(err.code(), tonic::Code::NotFound);
    }

    #[tokio::test]
    async fn add_path_stream_rejects_request_with_invalid_path() {
        let svc = make_grpc_service();
        let req = add_path_stream_req(vec![
            ipv4_path("10.1.0.0", 24, "10.0.0.1"),
            ipv4_path("not-a-prefix", 24, "10.0.0.1"),
        ]);
        let err = svc.add_path_stream_request(req).await.unwrap_err();
        assert_eq!(err.code(), tonic::Code::InvalidArgument);
        assert_eq!(loc_rib_len(&svc, Family::IPV4), 0);
    }

    #[tokio::test]
    async fn add_path_stream_rejects_unsupported_table_type() {
        let svc = make_grpc_service();
        for table_type in [
            api::TableType::Unspecified,
            api::TableType::AdjIn,
            api::TableType::AdjOut,
        ] {
            let req = api::AddPathStreamRequest {
                table_type: table_type as i32,
                ..add_path_stream_req(vec![ipv4_path("10.1.0.0", 24, "10.0.0.1")])
            };
            let err = svc.add_path_stream_request(req).await.unwrap_err();
            assert_eq!(err.code(), tonic::Code::InvalidArgument);
        }
        assert_eq!(loc_rib_len(&svc, Family::IPV4), 0);
    }

    #[tokio::test]
    async fn add_path_rejects_unsupported_table_type() {
        let svc = make_grpc_service();
        for table_type in [api::TableType::AdjIn, api::TableType::AdjOut] {
            let err = svc
                .add_path(tonic::Request::new(api::AddPathRequest {
                    table_type: table_type as i32,
                    path: Some(ipv4_path("10.1.0.0", 24, "10.0.0.1")),
                    ..Default::default()
                }))
                .await
                .unwrap_err();
            assert_eq!(err.code(), tonic::Code::InvalidArgument);
        }
        let err = svc
            .add_path(tonic::Request::new(api::AddPathRequest {
                table_type: 100,
                path: Some(ipv4_path("10.1.0.0", 24, "10.0.0.1")),
                ..Default::default()
            }))
            .await
            .unwrap_err();
        assert_eq!(err.code(), tonic::Code::InvalidArgument);
        assert_eq!(loc_rib_len(&svc, Family::IPV4), 0);
    }

    #[tokio::test]
    async fn add_path_returns_valid_uuid() {
        let svc = make_grpc_service();
        let req = tonic::Request::new(api::AddPathRequest {
            path: Some(ipv4_path("10.3.0.0", 24, "10.0.0.1")),
            ..Default::default()
        });
        let uuid = svc.add_path(req).await.unwrap().into_inner().uuid;
        assert_eq!(uuid.len(), 16);
        assert!(uuid::Uuid::from_slice(&uuid).is_ok());
    }

    #[tokio::test]
    async fn add_path_returns_unique_uuids() {
        let svc = make_grpc_service();
        let req1 = tonic::Request::new(api::AddPathRequest {
            path: Some(ipv4_path("10.4.0.0", 24, "10.0.0.1")),
            ..Default::default()
        });
        let req2 = tonic::Request::new(api::AddPathRequest {
            path: Some(ipv4_path("10.5.0.0", 24, "10.0.0.1")),
            ..Default::default()
        });
        let uuid1 = svc.add_path(req1).await.unwrap().into_inner().uuid;
        let uuid2 = svc.add_path(req2).await.unwrap().into_inner().uuid;
        assert_ne!(uuid1, uuid2);
    }

    #[tokio::test]
    async fn delete_path_without_selectors_is_idempotent() {
        let svc = make_grpc_service();
        let req = tonic::Request::new(api::DeletePathRequest {
            uuid: vec![],
            ..Default::default()
        });
        svc.delete_path(req).await.unwrap();
        assert!(svc.tables.collect_loc_rib_paths(Family::IPV4).is_empty());
    }

    #[tokio::test]
    async fn delete_path_by_nlri_is_idempotent_and_invalidates_uuids() {
        for family in [
            Family::IPV4,
            Family::IPV6,
            Family::IPV4_FLOWSPEC,
            Family::IPV6_FLOWSPEC,
        ] {
            let svc = make_grpc_service();
            let path = gobgp_binary_path(family);
            let first = add_gobgp_path(&svc, path.clone()).await.unwrap().uuid;
            let second = add_gobgp_path(&svc, path.clone()).await.unwrap().uuid;
            let request = api::DeletePathRequest {
                path: Some(path.clone()),
                ..Default::default()
            };
            svc.delete_path(tonic::Request::new(request.clone()))
                .await
                .unwrap();
            assert!(svc.tables.collect_loc_rib_paths(family).is_empty());
            svc.delete_path(tonic::Request::new(request)).await.unwrap();
            let current = add_gobgp_path(&svc, path).await.unwrap().uuid;
            for stale in [first, second] {
                assert_eq!(
                    delete_gobgp_path(&svc, stale).await.unwrap_err().code(),
                    tonic::Code::NotFound
                );
            }
            assert_eq!(svc.tables.collect_loc_rib_paths(family).len(), 1);
            delete_gobgp_path(&svc, current).await.unwrap();
        }
    }

    #[tokio::test]
    async fn delete_path_by_structured_nlri_needs_no_attributes() {
        let svc = make_grpc_service();
        let mut path = ipv4_path("10.2.0.0", 24, "10.0.0.1");
        add_gobgp_path(&svc, path.clone()).await.unwrap();
        path.pattrs.clear();
        svc.delete_path(tonic::Request::new(api::DeletePathRequest {
            path: Some(path),
            ..Default::default()
        }))
        .await
        .unwrap();
        assert!(svc.tables.collect_loc_rib_paths(Family::IPV4).is_empty());
    }

    #[tokio::test]
    async fn delete_path_by_nlri_preserves_other_identifiers_and_prefixes() {
        let svc = make_grpc_service();
        let path = ipv4_path_with_id("10.2.0.0", 24, "10.0.0.1", 1);
        let removed = add_gobgp_path(&svc, path.clone()).await.unwrap().uuid;
        let other_id = add_gobgp_path(&svc, ipv4_path_with_id("10.2.0.0", 24, "10.0.0.2", 2))
            .await
            .unwrap()
            .uuid;
        let other_prefix = add_gobgp_path(&svc, ipv4_path("10.3.0.0", 24, "10.0.0.3"))
            .await
            .unwrap()
            .uuid;
        svc.delete_path(tonic::Request::new(api::DeletePathRequest {
            path: Some(path),
            ..Default::default()
        }))
        .await
        .unwrap();
        let paths = svc.tables.collect_loc_rib_paths(Family::IPV4);
        assert_eq!(paths.len(), 2);
        assert!(paths.iter().all(|p| p.current_paths.len() == 1));
        assert_eq!(
            delete_gobgp_path(&svc, removed).await.unwrap_err().code(),
            tonic::Code::NotFound
        );
        delete_gobgp_path(&svc, other_id).await.unwrap();
        delete_gobgp_path(&svc, other_prefix).await.unwrap();
    }

    #[tokio::test]
    async fn delete_path_by_nlri_preserves_peer_routes() {
        let svc = make_grpc_service();
        let path = ipv4_path("10.2.0.0", 24, "10.0.0.1");
        add_gobgp_path(&svc, path.clone()).await.unwrap();
        let family = Family::IPV4;
        let installed = svc.tables.collect_loc_rib_paths(family);
        let local = installed[0].new_best().unwrap();
        let peer = Arc::new(table::Source::new(
            "192.0.2.1".parse().unwrap(),
            "192.0.2.2".parse().unwrap(),
            65002,
            65001,
            Ipv4Addr::new(192, 0, 2, 1),
            PeerRole::Ebgp,
        ));
        svc.tables.insert_route(
            peer.clone(),
            family,
            packet::PathNlri {
                path_id: 0,
                nlri: installed[0].net.clone(),
            },
            local.nexthop,
            local.attr.clone(),
            None,
            0,
        );
        svc.delete_path(tonic::Request::new(api::DeletePathRequest {
            path: Some(path),
            ..Default::default()
        }))
        .await
        .unwrap();
        let paths = svc.tables.collect_loc_rib_paths(family);
        assert_eq!(paths.len(), 1);
        assert_eq!(paths[0].current_paths.len(), 1);
        assert!(Arc::ptr_eq(&paths[0].current_paths[0].source, &peer));
    }

    #[tokio::test]
    async fn delete_path_by_nlri_preserves_other_vrfs() {
        for family in [Family::IPV4, Family::IPV6] {
            let svc = make_grpc_service();
            for (name, rd) in [("blue", 1), ("red", 2)] {
                svc.add_vrf(tonic::Request::new(make_vrf_req(
                    name, 65000, rd, 65000, rd,
                )))
                .await
                .unwrap();
            }
            let path = gobgp_binary_path(family);
            let global = add_gobgp_path(&svc, path.clone()).await.unwrap().uuid;
            let mut handles = vec![];
            for name in ["blue", "red"] {
                handles.push(
                    svc.add_path(tonic::Request::new(api::AddPathRequest {
                        table_type: api::TableType::Vrf as i32,
                        vrf_id: name.into(),
                        path: Some(path.clone()),
                    }))
                    .await
                    .unwrap()
                    .into_inner()
                    .uuid,
                );
            }
            svc.delete_path(tonic::Request::new(api::DeletePathRequest {
                table_type: api::TableType::Vrf as i32,
                vrf_id: "blue".into(),
                path: Some(path),
                ..Default::default()
            }))
            .await
            .unwrap();
            let vpn = if family == Family::IPV4 {
                Family::IPV4_VPN
            } else {
                Family::IPV6_VPN
            };
            assert_eq!(svc.tables.collect_loc_rib_paths(vpn).len(), 1);
            assert_eq!(svc.tables.collect_loc_rib_paths(family).len(), 1);
            assert_eq!(
                delete_gobgp_path(&svc, handles.remove(0))
                    .await
                    .unwrap_err()
                    .code(),
                tonic::Code::NotFound
            );
            delete_gobgp_path(&svc, handles.remove(0)).await.unwrap();
            delete_gobgp_path(&svc, global).await.unwrap();
        }
    }

    #[tokio::test]
    async fn delete_path_rejects_invalid_selectors_without_removing_routes() {
        let svc = make_grpc_service();
        let path = gobgp_binary_path(Family::IPV4);
        let uuid = add_gobgp_path(&svc, path.clone()).await.unwrap().uuid;
        let mut bad_path = path.clone();
        bad_path.nlri_binary = vec![32, 1];
        let mut requests = vec![api::DeletePathRequest {
            path: Some(bad_path),
            ..Default::default()
        }];
        for table_type in [
            api::TableType::Local as i32,
            api::TableType::AdjIn as i32,
            api::TableType::AdjOut as i32,
            99,
        ] {
            requests.push(api::DeletePathRequest {
                table_type,
                path: Some(path.clone()),
                ..Default::default()
            });
        }
        requests.push(api::DeletePathRequest {
            table_type: api::TableType::Vrf as i32,
            path: Some(path.clone()),
            ..Default::default()
        });
        for req in requests {
            assert_eq!(
                svc.delete_path(tonic::Request::new(req))
                    .await
                    .unwrap_err()
                    .code(),
                tonic::Code::InvalidArgument
            );
        }
        assert_eq!(
            svc.delete_path(tonic::Request::new(api::DeletePathRequest {
                table_type: api::TableType::Vrf as i32,
                vrf_id: "missing".into(),
                path: Some(path),
                ..Default::default()
            }))
            .await
            .unwrap_err()
            .code(),
            tonic::Code::NotFound
        );
        assert_eq!(svc.tables.collect_loc_rib_paths(Family::IPV4).len(), 1);
        delete_gobgp_path(&svc, uuid).await.unwrap();
    }

    #[tokio::test]
    async fn delete_path_uuid_takes_precedence_over_path() {
        let svc = make_grpc_service();
        let uuid = add_gobgp_path(&svc, ipv4_path("10.2.0.0", 24, "10.0.0.1"))
            .await
            .unwrap()
            .uuid;
        svc.delete_path(tonic::Request::new(api::DeletePathRequest {
            uuid,
            path: Some(api::Path::default()),
            ..Default::default()
        }))
        .await
        .unwrap();
        assert!(svc.tables.collect_loc_rib_paths(Family::IPV4).is_empty());
        assert_eq!(
            delete_gobgp_path(&svc, vec![1, 2])
                .await
                .unwrap_err()
                .code(),
            tonic::Code::InvalidArgument
        );
    }

    #[tokio::test]
    async fn delete_path_with_unknown_uuid_returns_not_found() {
        let svc = make_grpc_service();
        let unknown_uuid = uuid::Uuid::new_v4().as_bytes().to_vec();
        let req = tonic::Request::new(api::DeletePathRequest {
            uuid: unknown_uuid,
            ..Default::default()
        });
        let err = svc.delete_path(req).await.unwrap_err();
        assert_eq!(err.code(), tonic::Code::NotFound);
    }

    #[tokio::test]
    async fn delete_path_all_respects_family_and_preserves_nonlocal_routes() {
        let svc = make_grpc_service();
        let path = ipv4_path("10.2.0.0", 24, "10.0.0.1");
        let mut handles = vec![add_gobgp_path(&svc, path.clone()).await.unwrap().uuid];
        handles.push(
            add_gobgp_path(
                &svc,
                api::Path {
                    identifier: 2,
                    ..path
                },
            )
            .await
            .unwrap()
            .uuid,
        );
        let ipv6 = add_gobgp_path(&svc, gobgp_binary_path(Family::IPV6))
            .await
            .unwrap()
            .uuid;
        let installed = svc.tables.collect_loc_rib_paths(Family::IPV4);
        let local = installed[0].new_best().unwrap();
        let peer = Arc::new(table::Source::new(
            "192.0.2.1".parse().unwrap(),
            "192.0.2.2".parse().unwrap(),
            65002,
            65001,
            Ipv4Addr::new(192, 0, 2, 1),
            PeerRole::Ebgp,
        ));
        for source in [peer, table::Source::kernel()] {
            svc.tables.insert_route(
                source,
                Family::IPV4,
                packet::PathNlri {
                    path_id: 0,
                    nlri: installed[0].net.clone(),
                },
                local.nexthop,
                local.attr.clone(),
                None,
                0,
            );
        }
        // This policy-filtered local path has no UUID and is absent from Loc-RIB.
        svc.tables.shards[0].lock().unwrap().rtable.insert(
            table::Source::local(),
            Family::IPV4,
            packet::Nlri::from_str("10.3.0.0/24").unwrap(),
            7,
            local.nexthop,
            local.attr.clone(),
            None,
            true,
            false,
            None,
            0,
        );
        let request = api::DeletePathRequest {
            family: Some(convert::family_to_api(Family::IPV4)),
            ..Default::default()
        };
        svc.delete_path(tonic::Request::new(request.clone()))
            .await
            .unwrap();
        assert!(
            svc.tables.shards[0]
                .lock()
                .unwrap()
                .rtable
                .iter_reach(Family::IPV4)
                .all(|r| !r.source.is_local())
        );
        assert_eq!(
            svc.tables.collect_loc_rib_paths(Family::IPV4)[0]
                .current_paths
                .len(),
            2
        );
        assert_eq!(svc.tables.collect_loc_rib_paths(Family::IPV6).len(), 1);
        for uuid in handles {
            assert_eq!(
                delete_gobgp_path(&svc, uuid).await.unwrap_err().code(),
                tonic::Code::NotFound
            );
        }
        svc.delete_path(tonic::Request::new(request)).await.unwrap();
        svc.delete_path(tonic::Request::new(api::DeletePathRequest::default()))
            .await
            .unwrap();
        assert!(svc.tables.collect_loc_rib_paths(Family::IPV6).is_empty());
        assert_eq!(
            delete_gobgp_path(&svc, ipv6).await.unwrap_err().code(),
            tonic::Code::NotFound
        );
        assert_eq!(
            svc.tables.collect_loc_rib_paths(Family::IPV4)[0]
                .current_paths
                .len(),
            2
        );
    }

    #[tokio::test]
    async fn delete_path_all_vrf_respects_family_and_label_scope() {
        let svc = make_grpc_service();
        // Even with the same RD, each VRF's distinct export label scopes deletion.
        for name in ["blue", "red"] {
            svc.add_vrf(tonic::Request::new(make_vrf_req(name, 65000, 1, 65000, 1)))
                .await
                .unwrap();
            for family in [Family::IPV4, Family::IPV6] {
                svc.add_path(tonic::Request::new(api::AddPathRequest {
                    table_type: api::TableType::Vrf as i32,
                    vrf_id: name.into(),
                    path: Some(gobgp_binary_path(family)),
                }))
                .await
                .unwrap();
            }
        }
        let global = add_gobgp_path(&svc, gobgp_binary_path(Family::IPV4))
            .await
            .unwrap()
            .uuid;
        let request = api::DeletePathRequest {
            table_type: api::TableType::Vrf as i32,
            vrf_id: "blue".into(),
            family: Some(convert::family_to_api(Family::IPV4)),
            ..Default::default()
        };
        svc.delete_path(tonic::Request::new(request.clone()))
            .await
            .unwrap();
        assert_eq!(svc.tables.collect_loc_rib_paths(Family::IPV4_VPN).len(), 1);
        assert_eq!(svc.tables.collect_loc_rib_paths(Family::IPV6_VPN).len(), 2);
        let mut invalid = request.clone();
        invalid.family = Some(convert::family_to_api(Family::IPV4_FLOWSPEC));
        assert_eq!(
            svc.delete_path(tonic::Request::new(invalid))
                .await
                .unwrap_err()
                .code(),
            tonic::Code::InvalidArgument
        );
        svc.delete_path(tonic::Request::new(api::DeletePathRequest {
            family: None,
            ..request
        }))
        .await
        .unwrap();
        assert_eq!(svc.tables.collect_loc_rib_paths(Family::IPV4_VPN).len(), 1);
        assert_eq!(svc.tables.collect_loc_rib_paths(Family::IPV6_VPN).len(), 1);
        assert_eq!(svc.tables.collect_loc_rib_paths(Family::IPV4).len(), 1);
        delete_gobgp_path(&svc, global).await.unwrap();
    }

    fn ipv4_path_with_id(prefix: &str, prefix_len: u32, nexthop: &str, path_id: u32) -> api::Path {
        api::Path {
            identifier: path_id,
            ..ipv4_path(prefix, prefix_len, nexthop)
        }
    }

    #[tokio::test]
    async fn add_path_with_path_id_inserts_route() {
        let svc = make_grpc_service();
        let req = tonic::Request::new(api::AddPathRequest {
            path: Some(ipv4_path_with_id("10.6.0.0", 24, "10.0.0.1", 1)),
            ..Default::default()
        });
        svc.add_path(req).await.unwrap();
        let t = svc.tables.shards[0].lock().unwrap();
        assert_eq!(t.rtable.collect_loc_rib_paths(&Family::IPV4).len(), 1);
    }

    #[tokio::test]
    async fn add_path_with_different_path_ids_coexist() {
        let svc = make_grpc_service();
        let prefix = "10.7.0.0";

        let req1 = tonic::Request::new(api::AddPathRequest {
            path: Some(ipv4_path_with_id(prefix, 24, "10.0.0.1", 1)),
            ..Default::default()
        });
        let req2 = tonic::Request::new(api::AddPathRequest {
            path: Some(ipv4_path_with_id(prefix, 24, "10.0.0.2", 2)),
            ..Default::default()
        });
        let uuid1 = svc.add_path(req1).await.unwrap().into_inner().uuid;
        let uuid2 = svc.add_path(req2).await.unwrap().into_inner().uuid;

        {
            let t = svc.tables.shards[0].lock().unwrap();
            let entries = t.rtable.collect_loc_rib_paths(&Family::IPV4);
            assert_eq!(entries.len(), 1);
            assert_eq!(
                entries[0].current_paths.len(),
                2,
                "both path_id=1 and path_id=2 should coexist"
            );
        }

        svc.delete_path(tonic::Request::new(api::DeletePathRequest {
            uuid: uuid1,
            ..Default::default()
        }))
        .await
        .unwrap();
        {
            let t = svc.tables.shards[0].lock().unwrap();
            let entries = t.rtable.collect_loc_rib_paths(&Family::IPV4);
            assert_eq!(
                entries[0].current_paths.len(),
                1,
                "one path should remain after first delete"
            );
        }

        svc.delete_path(tonic::Request::new(api::DeletePathRequest {
            uuid: uuid2,
            ..Default::default()
        }))
        .await
        .unwrap();
        let t = svc.tables.shards[0].lock().unwrap();
        assert!(t.rtable.collect_loc_rib_paths(&Family::IPV4).is_empty());
    }

    // ---- apply_disconnect: export_map lifetime ----

    fn make_disconnect_info(negotiated_gr: Option<NegotiatedGr>) -> DisconnectInfo {
        let mut em = ExportMap::default();
        em.mark_sent(Family::IPV4, 1, 0);
        DisconnectInfo {
            role: crate::fsm::Role::Active,
            remote_addr: "10.0.0.1".parse().unwrap(),
            export_map: em,
            negotiated_gr,
            negotiated_llgr: None,
        }
    }

    #[tokio::test]
    async fn gr_disconnect_runs_without_panic() {
        let tables = make_tables();
        let context = make_context();
        let remote_addr: IpAddr = "10.0.0.1".parse().unwrap();
        let info = make_disconnect_info(Some(NegotiatedGr {
            families: vec![Family::IPV4],
            restart_time: std::time::Duration::from_secs(90),
            notification_enabled: false,
        }));
        apply_disconnect(&context, remote_addr, &tables, info).await;
    }

    #[tokio::test]
    async fn non_gr_disconnect_runs_without_panic() {
        let tables = make_tables();
        let context = make_context();
        let remote_addr: IpAddr = "10.0.0.1".parse().unwrap();
        let info = make_disconnect_info(None);
        apply_disconnect(&context, remote_addr, &tables, info).await;
    }

    // --- build_local_cap tests ---

    fn cap_code(c: &packet::Capability) -> u8 {
        c.into()
    }

    fn has_cap(caps: &[packet::Capability], code: u8) -> bool {
        caps.iter().any(|c| cap_code(c) == code)
    }

    const CAP_FOUR_OCTET_ASN: u8 = 65;
    const CAP_ADDPATH: u8 = 69;
    const CAP_EXTENDED_NEXTHOP: u8 = 5;
    const CAP_GRACEFUL_RESTART: u8 = 64;
    const CAP_ROUTE_REFRESH: u8 = 2;

    #[test]
    fn build_local_cap_always_advertises_route_refresh() {
        for remote_addr in ["10.0.0.1", "2001:db8::1"] {
            let caps = PeerParams::build_local_cap(
                remote_addr.parse().unwrap(),
                65001,
                &FnvHashMap::default(),
                None,
                None,
            );
            assert!(has_cap(&caps, CAP_ROUTE_REFRESH), "{remote_addr}");
            assert_eq!(
                caps.iter()
                    .filter(|c| cap_code(c) == CAP_ROUTE_REFRESH)
                    .count(),
                1
            );
        }
    }

    #[test]
    fn build_local_cap_ipv4_peer_no_families_defaults_to_ipv4() {
        let remote_addr: IpAddr = "10.0.0.1".parse().unwrap();
        let caps =
            PeerParams::build_local_cap(remote_addr, 65001, &FnvHashMap::default(), None, None);
        assert!(caps.iter().any(|c| matches!(
            c,
            packet::Capability::MultiProtocol(f) if *f == Family::IPV4
        )));
        assert!(has_cap(&caps, CAP_FOUR_OCTET_ASN));
        assert!(!has_cap(&caps, CAP_ADDPATH));
        assert!(has_cap(&caps, CAP_EXTENDED_NEXTHOP));
    }

    #[test]
    fn build_local_cap_ipv6_peer_no_families_defaults_to_ipv6() {
        let remote_addr: IpAddr = "2001:db8::1".parse().unwrap();
        let caps =
            PeerParams::build_local_cap(remote_addr, 65001, &FnvHashMap::default(), None, None);
        assert!(caps.iter().any(|c| matches!(
            c,
            packet::Capability::MultiProtocol(f) if *f == Family::IPV6
        )));
        assert!(!has_cap(&caps, CAP_EXTENDED_NEXTHOP));
    }

    #[test]
    fn build_local_cap_ipv6_peer_with_ipv4_family_includes_extended_nexthop() {
        let remote_addr: IpAddr = "2001:db8::1".parse().unwrap();
        let mut families = FnvHashMap::default();
        families.insert(Family::IPV4, 0u8);
        let caps = PeerParams::build_local_cap(remote_addr, 65001, &families, None, None);
        assert!(has_cap(&caps, CAP_EXTENDED_NEXTHOP));
        assert!(caps.iter().any(|c| matches!(
            c,
            packet::Capability::ExtendedNexthop(fams)
                if fams.iter().any(|(f, nh)| *f == Family::IPV4 && *nh == Family::AFI_IP6)
        )));
    }

    #[test]
    fn build_local_cap_ipv6_peer_ipv6_only_family_no_extended_nexthop() {
        let remote_addr: IpAddr = "2001:db8::1".parse().unwrap();
        let mut families = FnvHashMap::default();
        families.insert(Family::IPV6, 0u8);
        let caps = PeerParams::build_local_cap(remote_addr, 65001, &families, None, None);
        assert!(!has_cap(&caps, CAP_EXTENDED_NEXTHOP));
    }

    #[test]
    fn build_local_cap_ipv4_peer_with_ipv4_family_includes_extended_nexthop() {
        let remote_addr: IpAddr = "10.0.0.1".parse().unwrap();
        let mut families = FnvHashMap::default();
        families.insert(Family::IPV4, 0u8);
        let caps = PeerParams::build_local_cap(remote_addr, 65001, &families, None, None);
        assert!(caps.iter().any(|c| matches!(
            c,
            packet::Capability::ExtendedNexthop(fams)
                if fams == &vec![(Family::IPV4, Family::AFI_IP6)]
        )));
    }

    #[test]
    fn build_local_cap_extended_nexthop_only_rfc8950_families() {
        let supported = [
            Family::IPV4,
            Family::IPV4_MC,
            Family::IPV4_MPLS,
            Family::IPV4_VPN,
        ];
        let excluded = [
            Family::IPV6,
            Family::IPV4_SRPOLICY,
            Family::RTC,
            Family::IPV4_FLOWSPEC,
            Family::IPV4_MUP,
        ];
        let families = supported
            .into_iter()
            .chain(excluded)
            .map(|f| (f, 0))
            .collect();
        for remote_addr in ["10.0.0.1", "2001:db8::1"] {
            let caps = PeerParams::build_local_cap(
                remote_addr.parse().unwrap(),
                65001,
                &families,
                None,
                None,
            );
            let tuples = caps
                .iter()
                .find_map(|cap| match cap {
                    packet::Capability::ExtendedNexthop(tuples) => Some(tuples),
                    _ => None,
                })
                .unwrap();
            assert_eq!(tuples.len(), supported.len());
            for f in supported {
                assert!(tuples.contains(&(f, Family::AFI_IP6)));
            }
        }
    }

    #[test]
    fn build_local_cap_addpath_only_for_nonzero_modes() {
        let remote_addr: IpAddr = "10.0.0.1".parse().unwrap();
        let mut families = FnvHashMap::default();
        families.insert(Family::IPV4, 3u8); // mode > 0: include in AddPath
        families.insert(Family::IPV6, 0u8); // mode == 0: exclude from AddPath
        let caps = PeerParams::build_local_cap(remote_addr, 65001, &families, None, None);
        assert!(has_cap(&caps, CAP_ADDPATH));
        let addpath_families: Vec<Family> = caps
            .iter()
            .find_map(|c| {
                if let packet::Capability::AddPath(fams) = c {
                    Some(fams.iter().map(|(f, _)| *f).collect())
                } else {
                    None
                }
            })
            .unwrap_or_default();
        assert!(addpath_families.contains(&Family::IPV4));
        assert!(!addpath_families.contains(&Family::IPV6));
    }

    #[test]
    fn build_local_cap_no_addpath_when_all_modes_zero() {
        let remote_addr: IpAddr = "10.0.0.1".parse().unwrap();
        let mut families = FnvHashMap::default();
        families.insert(Family::IPV4, 0u8);
        families.insert(Family::IPV6, 0u8);
        let caps = PeerParams::build_local_cap(remote_addr, 65001, &families, None, None);
        assert!(!has_cap(&caps, CAP_ADDPATH));
    }

    #[test]
    fn build_local_cap_gr_notification_enabled_sets_n_bit() {
        let remote_addr: IpAddr = "10.0.0.1".parse().unwrap();
        let gr = GrPeerConfig {
            restart_time: 120,
            notification_enabled: true,
            families: vec![Family::IPV4],
        };
        let caps = PeerParams::build_local_cap(
            remote_addr,
            65001,
            &FnvHashMap::default(),
            Some(&gr),
            None,
        );
        let gr_cap = caps.iter().find_map(|c| {
            if let packet::Capability::GracefulRestart { flags, .. } = c {
                Some(*flags)
            } else {
                None
            }
        });
        assert!(has_cap(&caps, CAP_GRACEFUL_RESTART));
        assert_eq!(gr_cap.unwrap() & 0x4, 0x4, "N-bit must be set");
    }

    #[test]
    fn build_local_cap_gr_notification_disabled_clears_n_bit() {
        let remote_addr: IpAddr = "10.0.0.1".parse().unwrap();
        let gr = GrPeerConfig {
            restart_time: 120,
            notification_enabled: false,
            families: vec![Family::IPV4],
        };
        let caps = PeerParams::build_local_cap(
            remote_addr,
            65001,
            &FnvHashMap::default(),
            Some(&gr),
            None,
        );
        let gr_cap = caps.iter().find_map(|c| {
            if let packet::Capability::GracefulRestart { flags, .. } = c {
                Some(*flags)
            } else {
                None
            }
        });
        assert_eq!(gr_cap.unwrap() & 0x4, 0, "N-bit must not be set");
    }

    fn make_peer_params(toml: &str) -> PeerParams {
        let neighbor: rustybgp_config::generate::Neighbor =
            toml::from_str(toml).expect("invalid TOML");
        PeerParams::try_from(&neighbor).expect("PeerParams::try_from failed")
    }

    #[test]
    fn peer_config_basic() {
        let p = make_peer_params(
            r#"
[config]
neighbor-address = "10.0.0.1"
peer-as = 65002
"#,
        );
        assert_eq!(p.remote_addr, "10.0.0.1".parse::<IpAddr>().unwrap());
        assert_eq!(p.expected_remote_asn, 65002);
    }

    #[test]
    fn peer_config_local_as() {
        let p = make_peer_params(
            r#"
[config]
neighbor-address = "10.0.0.1"
peer-as = 65002
local-as = 65001
"#,
        );
        assert_eq!(p.local_asn, 65001);
    }

    #[test]
    fn peer_config_admin_down() {
        let p = make_peer_params(
            r#"
[config]
neighbor-address = "10.0.0.1"
peer-as = 65002
admin-down = true
"#,
        );
        assert!(p.admin_down);
    }

    #[test]
    fn peer_config_auth_password() {
        let p = make_peer_params(
            r#"
[config]
neighbor-address = "10.0.0.1"
peer-as = 65002
auth-password = "secret"
"#,
        );
        assert_eq!(p.password.as_deref(), Some("secret"));
    }

    #[test]
    fn peer_config_hold_time() {
        let p = make_peer_params(
            r#"
[config]
neighbor-address = "10.0.0.1"
peer-as = 65002

[timers.config]
hold-time = 90.0
"#,
        );
        assert_eq!(p.holdtime, 90);
    }

    #[test]
    fn peer_config_connect_retry() {
        let p = make_peer_params(
            r#"
[config]
neighbor-address = "10.0.0.1"
peer-as = 65002

[timers.config]
connect-retry = 10.0
"#,
        );
        assert_eq!(p.connect_retry_time, 10);
    }

    #[test]
    fn peer_config_passive_mode() {
        let p = make_peer_params(
            r#"
[config]
neighbor-address = "10.0.0.1"
peer-as = 65002

[transport.config]
passive-mode = true
"#,
        );
        assert!(p.passive);
    }

    #[test]
    fn peer_config_remote_port() {
        let p = make_peer_params(
            r#"
[config]
neighbor-address = "10.0.0.1"
peer-as = 65002

[transport.config]
remote-port = 1179
"#,
        );
        assert_eq!(p.remote_port, 1179);
    }

    #[test]
    fn peer_config_multihop_ttl() {
        let p = make_peer_params(
            r#"
[config]
neighbor-address = "10.0.0.1"
peer-as = 65002

[ebgp-multihop.config]
enabled = true
multihop-ttl = 3
"#,
        );
        assert_eq!(p.multihop_ttl, Some(3));
    }

    #[test]
    fn peer_config_multihop_disabled() {
        let p = make_peer_params(
            r#"
[config]
neighbor-address = "10.0.0.1"
peer-as = 65002

[ebgp-multihop.config]
enabled = false
multihop-ttl = 3
"#,
        );
        assert_eq!(p.multihop_ttl, None);
    }

    #[test]
    fn peer_config_route_server_client() {
        let p = make_peer_params(
            r#"
[config]
neighbor-address = "10.0.0.1"
peer-as = 65002

[route-server.config]
route-server-client = true
"#,
        );
        assert!(p.rs_client);
    }

    #[test]
    fn peer_config_afi_safis_ipv4_ipv6() {
        let p = make_peer_params(
            r#"
[config]
neighbor-address = "10.0.0.1"
peer-as = 65002

[[afi-safis]]
[afi-safis.config]
afi-safi-name = "ipv4-unicast"

[[afi-safis]]
[afi-safis.config]
afi-safi-name = "ipv6-unicast"
"#,
        );
        assert!(p.families.contains_key(&packet::Family::IPV4));
        assert!(p.families.contains_key(&packet::Family::IPV6));
        assert_eq!(p.families.len(), 2);
    }

    #[test]
    fn peer_config_addpath_receive_only() {
        let p = make_peer_params(
            r#"
[config]
neighbor-address = "10.0.0.1"
peer-as = 65002

[[afi-safis]]
[afi-safis.config]
afi-safi-name = "ipv4-unicast"
[afi-safis.add-paths.config]
receive = true
"#,
        );
        // mode bit 0 = receive
        assert_eq!(p.families.get(&packet::Family::IPV4).copied(), Some(1));
    }

    #[test]
    fn peer_config_addpath_send_only() {
        let p = make_peer_params(
            r#"
[config]
neighbor-address = "10.0.0.1"
peer-as = 65002

[[afi-safis]]
[afi-safis.config]
afi-safi-name = "ipv4-unicast"
[afi-safis.add-paths.config]
send-max = 2
"#,
        );
        // mode bit 1 = send
        assert_eq!(p.families.get(&packet::Family::IPV4).copied(), Some(2));
        assert_eq!(p.send_max.get(&packet::Family::IPV4).copied(), Some(2));
    }

    #[test]
    fn peer_config_addpath_both() {
        let p = make_peer_params(
            r#"
[config]
neighbor-address = "10.0.0.1"
peer-as = 65002

[[afi-safis]]
[afi-safis.config]
afi-safi-name = "ipv4-unicast"
[afi-safis.add-paths.config]
receive = true
send-max = 3
"#,
        );
        // mode bits 0+1 = 3
        assert_eq!(p.families.get(&packet::Family::IPV4).copied(), Some(3));
        assert_eq!(p.send_max.get(&packet::Family::IPV4).copied(), Some(3));
    }

    #[test]
    fn peer_config_prefix_limit_ipv4() {
        let p = make_peer_params(
            r#"
[config]
neighbor-address = "10.0.0.1"
peer-as = 65002

[[afi-safis]]
[afi-safis.config]
afi-safi-name = "ipv4-unicast"
[afi-safis.ipv4-unicast.prefix-limit.config]
max-prefixes = 1000
"#,
        );
        assert_eq!(
            p.prefix_limits.get(&packet::Family::IPV4).copied(),
            Some(1000)
        );
    }

    #[test]
    fn peer_config_prefix_limit_ipv6() {
        let p = make_peer_params(
            r#"
[config]
neighbor-address = "::1"
peer-as = 65002

[[afi-safis]]
[afi-safis.config]
afi-safi-name = "ipv6-unicast"
[afi-safis.ipv6-unicast.prefix-limit.config]
max-prefixes = 500
"#,
        );
        assert_eq!(
            p.prefix_limits.get(&packet::Family::IPV6).copied(),
            Some(500)
        );
    }

    #[test]
    fn peer_config_graceful_restart() {
        let p = make_peer_params(
            r#"
[config]
neighbor-address = "10.0.0.1"
peer-as = 65002

[graceful-restart.config]
enabled = true
restart-time = 30

[[afi-safis]]
[afi-safis.config]
afi-safi-name = "ipv4-unicast"
[afi-safis.mp-graceful-restart.config]
enabled = true
"#,
        );
        let gr = p
            .graceful_restart
            .as_ref()
            .expect("graceful_restart is None");
        assert_eq!(gr.restart_time, 30);
        assert!(gr.families.contains(&packet::Family::IPV4));
    }

    #[test]
    fn peer_config_graceful_restart_notification_enabled() {
        let p = make_peer_params(
            r#"
[config]
neighbor-address = "10.0.0.1"
peer-as = 65002

[graceful-restart.config]
enabled = true
notification-enabled = true

[[afi-safis]]
[afi-safis.config]
afi-safi-name = "ipv4-unicast"
[afi-safis.mp-graceful-restart.config]
enabled = true
"#,
        );
        let gr = p
            .graceful_restart
            .as_ref()
            .expect("graceful_restart is None");
        assert!(gr.notification_enabled);
    }

    #[test]
    fn peer_config_graceful_restart_no_families_yields_none() {
        // GR enabled but no afi-safi has mp-graceful-restart enabled -> no GR config
        let p = make_peer_params(
            r#"
[config]
neighbor-address = "10.0.0.1"
peer-as = 65002

[graceful-restart.config]
enabled = true

[[afi-safis]]
[afi-safis.config]
afi-safi-name = "ipv4-unicast"
"#,
        );
        assert!(p.graceful_restart.is_none());
    }

    #[test]
    fn peer_config_defaults() {
        let p = make_peer_params(
            r#"
[config]
neighbor-address = "10.0.0.1"
peer-as = 65002
"#,
        );
        assert_eq!(p.holdtime, PeerParams::DEFAULT_HOLD_TIME);
        assert_eq!(p.connect_retry_time, PeerParams::DEFAULT_CONNECT_RETRY_TIME);
        assert_eq!(p.remote_port, Global::BGP_PORT);
        assert!(!p.passive);
        assert!(!p.rs_client);
        assert!(!p.admin_down);
        assert_eq!(p.local_asn, 0);
        assert!(p.multihop_ttl.is_none());
        assert!(p.password.is_none());
        assert!(p.graceful_restart.is_none());
    }

    #[test]
    fn peer_config_missing_neighbor_address() {
        let neighbor: rustybgp_config::generate::Neighbor = toml::from_str(
            r#"
[config]
peer-as = 65002
"#,
        )
        .expect("invalid TOML");
        assert!(PeerParams::try_from(&neighbor).is_err());
    }

    #[test]
    fn peer_config_missing_peer_as() {
        let neighbor: rustybgp_config::generate::Neighbor = toml::from_str(
            r#"
[config]
neighbor-address = "10.0.0.1"
"#,
        )
        .expect("invalid TOML");
        assert!(PeerParams::try_from(&neighbor).is_err());
    }

    // ---- rpki server config ----

    fn rpki_sockaddr_from_config(s: &rustybgp_config::generate::RpkiServer) -> Option<SocketAddr> {
        let addr = s.config.as_ref().and_then(|c| c.address);
        let port = s
            .config
            .as_ref()
            .and_then(|c| c.port)
            .map(|p| p as u16)
            .unwrap_or(323);
        addr.map(|a| SocketAddr::new(a, port))
    }

    #[test]
    fn rpki_server_config_address_and_explicit_port() {
        let s: rustybgp_config::generate::RpkiServer = toml::from_str(
            r#"
[config]
address = "192.0.2.1"
port = 3323
"#,
        )
        .expect("invalid TOML");
        assert_eq!(
            rpki_sockaddr_from_config(&s),
            Some("192.0.2.1:3323".parse().unwrap())
        );
    }

    #[test]
    fn rpki_server_config_default_port_is_323() {
        let s: rustybgp_config::generate::RpkiServer = toml::from_str(
            r#"
[config]
address = "192.0.2.1"
"#,
        )
        .expect("invalid TOML");
        assert_eq!(
            rpki_sockaddr_from_config(&s),
            Some("192.0.2.1:323".parse().unwrap())
        );
    }

    #[test]
    fn rpki_server_config_missing_address_yields_none() {
        let s: rustybgp_config::generate::RpkiServer = toml::from_str(
            r#"
[config]
port = 3323
"#,
        )
        .expect("invalid TOML");
        assert!(rpki_sockaddr_from_config(&s).is_none());
    }

    // ---- rx_update: loop detection (RFC 4271 §9.1.2, RFC 4456 §8) ----
    //
    // new_for_test sets local_router_id = 1.0.0.1 and local_asn = 65001.  Each
    // test first installs a valid path from the peer, then sends a looped
    // UPDATE for the same prefix: the looped UPDATE must act as an implicit
    // withdraw of the earlier path, not be ignored.

    fn reach_set(prefix: &str) -> Option<bgp::ReachNlri> {
        reach_set_with_id(prefix, 0)
    }

    fn reach_set_with_id(prefix: &str, path_id: u32) -> Option<bgp::ReachNlri> {
        Some(bgp::ReachNlri {
            family: Family::IPV4,
            entries: vec![packet::PathNlri {
                path_id,
                nlri: prefix.parse().unwrap(),
            }],
            nexthop: None,
        })
    }

    fn loop_test_session(tables: &TableHandle, role: PeerRole) -> PeerSession {
        let remote_addr: IpAddr = "10.0.0.2".parse().unwrap();
        let mut session = PeerSession::new_for_test(remote_addr, make_context(), tables.clone());
        session.export_ctx.role = role;
        let remote_asn = if role == PeerRole::Ebgp { 65002 } else { 65001 };
        session.source.insert(
            Family::IPV4,
            Arc::new(table::Source::new(
                remote_addr,
                "127.0.0.1".parse().unwrap(),
                remote_asn,
                65001,
                Ipv4Addr::new(10, 0, 0, 2),
                role,
            )),
        );
        session
    }

    fn origin_only() -> Arc<packet::PathAttributes> {
        Arc::new(packet::PathAttributes::new(vec![
            packet::Attribute::new_with_value(packet::Attribute::ORIGIN, 0).unwrap(),
        ]))
    }

    /// Install a valid path, send `looped` for the same prefix, and assert the
    /// looped UPDATE withdrew the earlier path.
    async fn assert_loop_withdraws(
        session: &mut PeerSession,
        tables: &TableHandle,
        looped: Arc<packet::PathAttributes>,
    ) {
        assert!(
            !session
                .rx_update(reach_set("10.0.0.0/24"), None, origin_only(), 0u32)
                .await
        );
        assert_eq!(tables.table_state(Family::IPV4).num_destination, 1);

        let exceeded = session
            .rx_update(reach_set("10.0.0.0/24"), None, looped, 0u32)
            .await;

        assert!(!exceeded, "loop detection must not trigger CEASE");
        let state = tables.table_state(Family::IPV4);
        assert_eq!(
            state.num_destination, 0,
            "looped UPDATE must withdraw the peer's previous path"
        );
    }

    #[tokio::test]
    async fn rx_update_originator_id_loop_withdraws_route() {
        let tables = make_tables();
        let mut session = loop_test_session(&tables, PeerRole::Ibgp);
        // local_router_id is 1.0.0.1 in new_for_test
        let attrs = Arc::new(packet::PathAttributes::new(vec![
            packet::Attribute::new_with_value(
                packet::Attribute::ORIGINATOR_ID,
                u32::from(Ipv4Addr::new(1, 0, 0, 1)),
            )
            .unwrap(),
        ]));
        assert_loop_withdraws(&mut session, &tables, attrs).await;
    }

    #[tokio::test]
    async fn rx_update_cluster_list_loop_withdraws_route() {
        let tables = make_tables();
        let mut session = loop_test_session(&tables, PeerRole::IbgpRrClient);
        let local_cid = Ipv4Addr::new(1, 2, 3, 4);
        session
            .local_cluster_ids
            .store(Arc::new([local_cid].into_iter().collect()));
        let cid_bytes = u32::from(local_cid).to_be_bytes().to_vec();
        let attrs = Arc::new(packet::PathAttributes::new(vec![
            packet::Attribute::new_with_bin(packet::Attribute::CLUSTER_LIST, cid_bytes).unwrap(),
        ]));
        assert_loop_withdraws(&mut session, &tables, attrs).await;
    }

    // local cluster_id appears in the middle of a multi-entry CLUSTER_LIST
    #[tokio::test]
    async fn rx_update_cluster_list_loop_detects_middle_entry() {
        let tables = make_tables();
        let mut session = loop_test_session(&tables, PeerRole::Ibgp);
        let local_cid = Ipv4Addr::new(1, 2, 3, 4);
        session
            .local_cluster_ids
            .store(Arc::new([local_cid].into_iter().collect()));
        // CLUSTER_LIST: [2.0.0.2, 1.2.3.4 (local), 3.0.0.3]
        let mut cid_bytes = Vec::new();
        cid_bytes.extend_from_slice(&u32::from(Ipv4Addr::new(2, 0, 0, 2)).to_be_bytes());
        cid_bytes.extend_from_slice(&u32::from(local_cid).to_be_bytes());
        cid_bytes.extend_from_slice(&u32::from(Ipv4Addr::new(3, 0, 0, 3)).to_be_bytes());
        let attrs = Arc::new(packet::PathAttributes::new(vec![
            packet::Attribute::new_with_bin(packet::Attribute::CLUSTER_LIST, cid_bytes).unwrap(),
        ]));
        assert_loop_withdraws(&mut session, &tables, attrs).await;
    }

    fn as_path_attr(asns: &[u32]) -> Arc<packet::PathAttributes> {
        let mut bin = vec![packet::Attribute::AS_PATH_TYPE_SEQ, asns.len() as u8];
        for asn in asns {
            bin.extend_from_slice(&asn.to_be_bytes());
        }
        Arc::new(packet::PathAttributes::new(vec![
            packet::Attribute::new_with_value(packet::Attribute::ORIGIN, 0).unwrap(),
            packet::Attribute::new_with_bin(packet::Attribute::AS_PATH, bin).unwrap(),
        ]))
    }

    #[tokio::test]
    async fn rx_update_as_path_loop_withdraws_route() {
        let tables = make_tables();
        let mut session = loop_test_session(&tables, PeerRole::Ebgp);
        // local_asn is 65001 in new_for_test
        assert_loop_withdraws(&mut session, &tables, as_path_attr(&[65002, 65001])).await;
    }

    // Add-Path: the looped UPDATE withdraws only the path with the same path ID.
    #[tokio::test]
    async fn rx_update_as_path_loop_withdraws_matching_path_id_only() {
        let tables = make_tables();
        let mut session = loop_test_session(&tables, PeerRole::Ebgp);
        for id in [1, 2] {
            session
                .rx_update(reach_set_with_id("10.0.0.0/24", id), None, origin_only(), 0)
                .await;
        }
        assert_eq!(tables.table_state(Family::IPV4).num_path, 2);

        session
            .rx_update(
                reach_set_with_id("10.0.0.0/24", 2),
                None,
                as_path_attr(&[65002, 65001]),
                0,
            )
            .await;

        let state = tables.table_state(Family::IPV4);
        assert_eq!(state.num_destination, 1);
        assert_eq!(state.num_path, 1);
    }

    #[test]
    fn reach_as_withdraw_keeps_nlris_and_path_ids() {
        let reach = reach_set_with_id("10.0.0.0/24", 7).unwrap();
        let u = reach_as_withdraw(reach);
        assert_eq!(u.family, Family::IPV4);
        assert_eq!(u.entries.len(), 1);
        assert_eq!(u.entries[0].path_id, 7);
        assert_eq!(u.entries[0].nlri, "10.0.0.0/24".parse().unwrap());
    }

    fn frame(kind: u8, body: &[u8]) -> Vec<u8> {
        let mut wire = vec![0xff; 16];
        wire.extend_from_slice(&((19 + body.len()) as u16).to_be_bytes());
        wire.push(kind);
        wire.extend_from_slice(body);
        wire
    }

    async fn read_frame(stream: &mut TcpStream) -> Vec<u8> {
        let mut header = [0; 19];
        stream.read_exact(&mut header).await.unwrap();
        let mut wire = header.to_vec();
        wire.resize(u16::from_be_bytes([header[16], header[17]]) as usize, 0);
        stream.read_exact(&mut wire[19..]).await.unwrap();
        wire
    }

    async fn wait_prefixes(tables: &TableHandle, peer: IpAddr, expected: u64) {
        tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                if tables
                    .collect_peer_stats(&[peer])
                    .get(&peer)
                    .and_then(|s| s.get(&Family::IPV4))
                    .is_some_and(|s| s.received == expected && s.accepted == expected)
                {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("peer route counters did not converge");
    }

    #[tokio::test]
    async fn plain_ibgp_accepts_cluster_list_containing_router_id() {
        for role in [crate::fsm::Role::Active, crate::fsm::Role::Passive] {
            let global = make_global();
            let tables = make_tables();
            let (mut client, server) = loopback_pair().await;
            let peer_addr = client.local_addr().unwrap().ip();
            {
                let mut g = global.write().await;
                g.asn = 65001;
                g.router_id = "192.0.2.1".parse().unwrap();
                let mut params = default_peer_params(peer_addr);
                params.local_asn = 65001;
                params.expected_remote_asn = 65001;
                params.passive = true; // Do not retry after test teardown.
                params.families.insert(Family::IPV4, 0);
                g.add_peer(params, None).unwrap();
            }
            let session = accept_connection(&global, &tables, server, role)
                .await
                .unwrap();
            let (active_tx, _active_rx) = mpsc::unbounded_channel();
            let task = tokio::spawn(session.run(global.clone(), active_tx));
            tokio::time::timeout(Duration::from_secs(5), async {
                assert_eq!(read_frame(&mut client).await[18], 1); // OPEN
                let remote_open = bgp::Message::Open(bgp::Open {
                    as_number: 65001,
                    holdtime: HoldTime::new(90).unwrap(),
                    router_id: u32::from(Ipv4Addr::new(192, 0, 2, 2)),
                    capability: vec![
                        packet::Capability::MultiProtocol(Family::IPV4),
                        packet::Capability::FourOctetAsNumber(65001),
                    ],
                });
                let mut wire = bytes::BytesMut::new();
                bgp::PeerCodec::new()
                    .encode_to(&remote_open, &mut wire)
                    .unwrap();
                client.write_all(&wire).await.unwrap();
                assert_eq!(read_frame(&mut client).await[18], 4); // KEEPALIVE
                client.write_all(&frame(4, &[])).await.unwrap();
            })
            .await
            .expect("BGP handshake timed out");

            // Independently encoded UPDATE: a remote cluster happens to equal our
            // router ID, but this plain iBGP speaker has no local RR cluster.
            let attrs = [
                0x40, 1, 1, 0, // ORIGIN: IGP
                0x40, 2, 0, // empty AS_PATH (iBGP)
                0x40, 3, 4, 192, 0, 2, 2, // NEXT_HOP
                0x40, 5, 4, 0, 0, 0, 100, // LOCAL_PREF
                0x80, 9, 4, 192, 0, 2, 3, // different ORIGINATOR_ID
                0x80, 10, 4, 192, 0, 2, 1, // CLUSTER_LIST matches local router ID
            ];
            let prefix = [24, 198, 51, 100];
            let mut body = vec![0, 0];
            body.extend_from_slice(&(attrs.len() as u16).to_be_bytes());
            body.extend(attrs);
            body.extend(prefix);
            client.write_all(&frame(2, &body)).await.unwrap();
            wait_prefixes(&tables, peer_addr, 1).await;

            let mut withdrawal = (prefix.len() as u16).to_be_bytes().to_vec();
            withdrawal.extend(prefix);
            withdrawal.extend([0, 0]);
            client.write_all(&frame(2, &withdrawal)).await.unwrap();
            wait_prefixes(&tables, peer_addr, 0).await;
            drop(client);
            tokio::time::timeout(Duration::from_secs(5), task)
                .await
                .unwrap()
                .unwrap();
        }
    }

    fn attrs(cluster: Ipv4Addr) -> Arc<packet::PathAttributes> {
        Arc::new(packet::PathAttributes::new(vec![
            packet::Attribute::new_with_value(packet::Attribute::ORIGIN, 0).unwrap(),
            packet::Attribute::new_with_bin(
                packet::Attribute::CLUSTER_LIST,
                cluster.octets().to_vec(),
            )
            .unwrap(),
        ]))
    }

    fn rr_params(addr: &str, cluster: Option<Ipv4Addr>) -> PeerParams {
        let mut params = default_peer_params(addr.parse().unwrap());
        params.local_asn = 65001;
        params.expected_remote_asn = 65001;
        params.route_reflector = RouteReflectorConfig {
            route_reflector_client: true,
            route_reflector_cluster_id: cluster,
        };
        params
    }

    #[tokio::test]
    async fn cluster_loop_checks_all_local_clusters_from_clients_and_non_clients() {
        let global = make_global();
        let cid = Ipv4Addr::new(192, 0, 2, 10);
        let default_cid = global.read().await.router_id;
        {
            let mut g = global.write().await;
            g.add_peer(rr_params("10.0.0.3", Some(cid)), None).unwrap();
            g.add_peer(rr_params("10.0.0.4", None), None).unwrap();
        }
        for role in [PeerRole::Ibgp, PeerRole::IbgpRrClient] {
            let tables = make_tables();
            let peer = "10.0.0.2".parse().unwrap();
            let mut session = PeerSession::new_for_test(peer, make_context(), tables.clone());
            session.export_ctx.role = role;
            session.local_cluster_ids = global.read().await.local_cluster_ids.clone();
            session.source.insert(
                Family::IPV4,
                Arc::new(table::Source::new(
                    peer,
                    "10.0.0.1".parse().unwrap(),
                    65001,
                    65001,
                    "192.0.2.2".parse().unwrap(),
                    role,
                )),
            );
            for cluster in [cid, default_cid] {
                assert!(
                    !session
                        .rx_update(reach_set("198.51.100.0/24"), None, attrs(cluster), 0)
                        .await
                );
                assert_eq!(tables.table_state(Family::IPV4).num_destination, 0);
            }
            // A reflection path through a different cluster is valid.
            session
                .rx_update(
                    reach_set("198.51.100.0/24"),
                    None,
                    attrs(Ipv4Addr::new(192, 0, 2, 30)),
                    0,
                )
                .await;
            assert_eq!(tables.table_state(Family::IPV4).num_destination, 1);
            // ORIGINATOR_ID protection still applies to ordinary iBGP speakers.
            let originator = Arc::new(packet::PathAttributes::new(vec![
                packet::Attribute::new_with_value(
                    packet::Attribute::ORIGINATOR_ID,
                    u32::from(session.local_router_id),
                )
                .unwrap(),
            ]));
            session
                .rx_update(reach_set("203.0.113.0/24"), None, originator, 0)
                .await;
            assert_eq!(tables.table_state(Family::IPV4).num_destination, 1);
        }
    }

    #[tokio::test]
    async fn cluster_loop_configuration_updates_existing_sessions() {
        let svc = make_unstarted_grpc_service();
        let cid = Ipv4Addr::new(192, 0, 2, 10);
        let new_cid = Ipv4Addr::new(192, 0, 2, 20);
        // Hold the same shared reference that an already-established session uses.
        let ids = svc.global.read().await.local_cluster_ids.clone();
        assert!(ids.load().is_empty());
        {
            let mut g = svc.global.write().await;
            g.asn = 65001;
            g.router_id = Ipv4Addr::new(192, 0, 2, 1);
            // A cluster-id alone does not enable route reflection.
            let mut plain = rr_params("10.0.0.2", Some(cid));
            plain.route_reflector.route_reflector_client = false;
            g.add_peer(plain, None).unwrap();
            assert!(ids.load().is_empty());
            g.add_peer(rr_params("10.0.0.3", Some(cid)), None).unwrap();
            g.add_peer(rr_params("10.0.0.4", Some(cid)), None).unwrap();
        }
        assert_eq!(ids.load().len(), 1);
        assert!(ids.load().contains(&cid));
        let mut api_peer: api::Peer = {
            let g = svc.global.read().await;
            (&g.peers[&"10.0.0.3".parse::<IpAddr>().unwrap()].view(false)).into()
        };
        api_peer.conf = Some(api::PeerConf {
            neighbor_address: "10.0.0.3".to_string(),
            local_asn: 65001,
            peer_asn: 65001,
            ..Default::default()
        });
        api_peer
            .route_reflector
            .as_mut()
            .unwrap()
            .route_reflector_cluster_id = new_cid.to_string();
        svc.update_peer(tonic::Request::new(api::UpdatePeerRequest {
            peer: Some(api_peer),
            ..Default::default()
        }))
        .await
        .unwrap();
        assert!(ids.load().contains(&cid));
        assert!(ids.load().contains(&new_cid));
        for (addr, removed) in [("10.0.0.3", new_cid), ("10.0.0.4", cid)] {
            svc.delete_peer(tonic::Request::new(api::DeletePeerRequest {
                address: addr.to_string(),
                ..Default::default()
            }))
            .await
            .unwrap();
            assert!(!ids.load().contains(&removed));
        }
        assert!(ids.load().is_empty());
    }

    // --- VRF gRPC end-to-end ---

    fn two_octet_rt(asn: u32, local_admin: u32) -> api::RouteTarget {
        api::RouteTarget {
            rt: Some(api::route_target::Rt::TwoOctetAsSpecific(
                api::TwoOctetAsSpecificExtended {
                    is_transitive: true,
                    sub_type: 2,
                    asn,
                    local_admin,
                },
            )),
        }
    }

    fn make_vrf_req(
        name: &str,
        rd_asn: u32,
        rd_admin: u32,
        rt_asn: u32,
        rt_local: u32,
    ) -> api::AddVrfRequest {
        api::AddVrfRequest {
            vrf: Some(api::Vrf {
                name: name.to_string(),
                rd: Some(api::RouteDistinguisher {
                    rd: Some(api::route_distinguisher::Rd::TwoOctetAsn(
                        api::RouteDistinguisherTwoOctetAsn {
                            admin: rd_asn,
                            assigned: rd_admin,
                        },
                    )),
                }),
                import_rt: vec![two_octet_rt(rt_asn, rt_local)],
                export_rt: vec![two_octet_rt(rt_asn, rt_local)],
                ..Default::default()
            }),
        }
    }

    async fn collect_list_vrf(svc: &GrpcService, name: &str) -> Vec<api::Vrf> {
        let req = tonic::Request::new(api::ListVrfRequest {
            name: name.to_string(),
        });
        let stream = svc.list_vrf(req).await.unwrap().into_inner();
        stream
            .collect::<Vec<_>>()
            .await
            .into_iter()
            .filter_map(|r| r.ok()?.vrf)
            .collect()
    }

    async fn collect_list_path_vrf(
        svc: &GrpcService,
        vrf_name: &str,
        afi: i32,
        safi: i32,
    ) -> Vec<api::Destination> {
        let req = tonic::Request::new(api::ListPathRequest {
            table_type: api::TableType::Vrf as i32,
            name: vrf_name.to_string(),
            family: Some(api::Family { afi, safi }),
            ..Default::default()
        });
        let stream = svc.list_path(req).await.unwrap().into_inner();
        stream
            .collect::<Vec<_>>()
            .await
            .into_iter()
            .filter_map(|r| r.ok()?.destination)
            .collect()
    }

    #[tokio::test]
    async fn add_vrf_and_list_vrf() {
        let svc = make_grpc_service();
        svc.add_vrf(tonic::Request::new(make_vrf_req(
            "vrf1", 65000, 1, 65000, 1,
        )))
        .await
        .unwrap();
        let vrfs = collect_list_vrf(&svc, "vrf1").await;
        assert_eq!(vrfs.len(), 1);
        assert_eq!(vrfs[0].name, "vrf1");
    }

    #[tokio::test]
    async fn add_vrf_duplicate_returns_error() {
        let svc = make_grpc_service();
        svc.add_vrf(tonic::Request::new(make_vrf_req(
            "vrf1", 65000, 1, 65000, 1,
        )))
        .await
        .unwrap();
        let err = svc
            .add_vrf(tonic::Request::new(make_vrf_req(
                "vrf1", 65000, 2, 65000, 2,
            )))
            .await
            .unwrap_err();
        assert_eq!(err.code(), tonic::Code::AlreadyExists);
    }

    #[tokio::test]
    async fn delete_vrf_removes_it() {
        let svc = make_grpc_service();
        svc.add_vrf(tonic::Request::new(make_vrf_req(
            "vrf1", 65000, 1, 65000, 1,
        )))
        .await
        .unwrap();
        svc.delete_vrf(tonic::Request::new(api::DeleteVrfRequest {
            name: "vrf1".to_string(),
        }))
        .await
        .unwrap();
        let vrfs = collect_list_vrf(&svc, "vrf1").await;
        assert!(vrfs.is_empty());
    }

    #[tokio::test]
    async fn delete_vrf_not_found_returns_error() {
        let svc = make_grpc_service();
        let err = svc
            .delete_vrf(tonic::Request::new(api::DeleteVrfRequest {
                name: "noexist".to_string(),
            }))
            .await
            .unwrap_err();
        assert_eq!(err.code(), tonic::Code::NotFound);
    }

    #[tokio::test]
    async fn consecutive_vrfs_get_different_labels() {
        let svc = make_grpc_service();
        // Both VRFs use the same RT so both import the other's routes; they differ only by RD.
        // Injecting the same prefix into each VRF produces two distinct VPN NLRI (different labels),
        // which means the global IPV4_VPN table has two destinations.
        svc.add_vrf(tonic::Request::new(make_vrf_req(
            "vrf1", 65000, 1, 65000, 100,
        )))
        .await
        .unwrap();
        svc.add_vrf(tonic::Request::new(make_vrf_req(
            "vrf2", 65000, 2, 65000, 100,
        )))
        .await
        .unwrap();

        for vrf in ["vrf1", "vrf2"] {
            let req = tonic::Request::new(api::AddPathRequest {
                table_type: api::TableType::Vrf as i32,
                vrf_id: vrf.to_string(),
                path: Some(ipv4_path("10.1.0.0", 24, "10.0.0.1")),
            });
            svc.add_path(req).await.unwrap();
        }

        let req = tonic::Request::new(api::ListPathRequest {
            table_type: api::TableType::Global as i32,
            family: Some(api::Family { afi: 1, safi: 128 }),
            ..Default::default()
        });
        let stream = svc.list_path(req).await.unwrap().into_inner();
        let dests: Vec<_> = stream
            .collect::<Vec<_>>()
            .await
            .into_iter()
            .filter_map(|r| r.ok()?.destination)
            .collect();
        // Each VRF gets a unique label so they produce distinct VPN NLRI (two separate destinations)
        assert_eq!(
            dests.len(),
            2,
            "each VRF label yields a distinct VPN destination"
        );
    }

    #[tokio::test]
    async fn add_path_vrf_appears_in_global_vpn_table() {
        let svc = make_grpc_service();
        // Create VRF with RT 65000:100
        svc.add_vrf(tonic::Request::new(make_vrf_req(
            "vrf1", 65000, 100, 65000, 100,
        )))
        .await
        .unwrap();

        // Inject a plain IPv4 route via the VRF table type
        let req = tonic::Request::new(api::AddPathRequest {
            table_type: api::TableType::Vrf as i32,
            vrf_id: "vrf1".to_string(),
            path: Some(ipv4_path("10.1.0.0", 24, "10.0.0.1")),
        });
        svc.add_path(req).await.unwrap();

        // The route must appear in the global IPV4_VPN table (AFI=1, SAFI=128)
        let req = tonic::Request::new(api::ListPathRequest {
            table_type: api::TableType::Global as i32,
            family: Some(api::Family { afi: 1, safi: 128 }),
            ..Default::default()
        });
        let stream = svc.list_path(req).await.unwrap().into_inner();
        let dests: Vec<_> = stream
            .collect::<Vec<_>>()
            .await
            .into_iter()
            .filter_map(|r| r.ok()?.destination)
            .collect();
        assert_eq!(dests.len(), 1, "VPN route must be in global VPN table");
    }

    #[tokio::test]
    async fn list_path_vrf_shows_plain_prefix() {
        let svc = make_grpc_service();
        svc.add_vrf(tonic::Request::new(make_vrf_req(
            "vrf1", 65000, 100, 65000, 100,
        )))
        .await
        .unwrap();

        let req = tonic::Request::new(api::AddPathRequest {
            table_type: api::TableType::Vrf as i32,
            vrf_id: "vrf1".to_string(),
            path: Some(ipv4_path("192.0.2.0", 24, "10.0.0.1")),
        });
        svc.add_path(req).await.unwrap();

        // list_path with TABLE_TYPE_VRF applies ToLocal(): the destination prefix
        // and the path NLRI are plain unicast (IPv4/IPv6), matching GoBGP behavior.
        let dests = collect_list_path_vrf(&svc, "vrf1", 1, 1).await;
        assert_eq!(dests.len(), 1);
        // destination.prefix is a plain CIDR string ("192.0.2.0/24"), not VPN format.
        assert_eq!(
            dests[0].prefix, "192.0.2.0/24",
            "expected plain CIDR, got: {}",
            dests[0].prefix
        );
        // path.nlri must be IpAddressPrefix (plain), not LabeledVpnIpPrefix.
        let path_nlri = dests[0].paths[0].nlri.as_ref().unwrap();
        assert!(
            matches!(path_nlri.nlri, Some(api::nlri::Nlri::Prefix(_))),
            "expected plain IpAddressPrefix NLRI"
        );
    }

    #[tokio::test]
    async fn list_path_vrf_to_local_family_and_no_ext_community() {
        // ToLocal() must:
        //   1. return paths with unicast family (afi=1/safi=1 for IPv4), not VPN family
        //   2. remove EXTENDED_COMMUNITY attribute (export RTs) from each path
        let svc = make_grpc_service();
        svc.add_vrf(tonic::Request::new(make_vrf_req(
            "vrf1", 65000, 100, 65000, 100,
        )))
        .await
        .unwrap();

        let req = tonic::Request::new(api::AddPathRequest {
            table_type: api::TableType::Vrf as i32,
            vrf_id: "vrf1".to_string(),
            path: Some(ipv4_path("10.0.1.0", 24, "10.0.0.1")),
        });
        svc.add_path(req).await.unwrap();

        let dests = collect_list_path_vrf(&svc, "vrf1", 1, 1).await;
        assert_eq!(dests.len(), 1);

        let path = &dests[0].paths[0];

        // family must be IPv4 unicast (afi=1, safi=1), not IPv4 VPN (afi=1, safi=128)
        let fam = path.family.as_ref().expect("family must be set");
        assert_eq!(fam.afi, 1, "expected AFI_IP (1), got {}", fam.afi);
        assert_eq!(fam.safi, 1, "expected SAFI_UNICAST (1), got {}", fam.safi);

        // EXTENDED_COMMUNITY must not appear in the path attributes
        let has_ext_comm = path
            .pattrs
            .iter()
            .any(|a| matches!(a.attr, Some(api::attribute::Attr::ExtendedCommunities(_))));
        assert!(
            !has_ext_comm,
            "EXTENDED_COMMUNITY must be stripped from VRF list_path response"
        );
    }

    #[tokio::test]
    async fn list_path_vrf_ipv6_to_local() {
        // Verify ToLocal() works correctly for IPv6 VRF paths:
        //   destination.prefix must be plain IPv6 CIDR parseable by net.ParseCIDR,
        //   path NLRI must be IpAddressPrefix (not LabeledVpnIpPrefix),
        //   path family must be IPv6 unicast (afi=2, safi=1).
        let svc = make_grpc_service();
        svc.add_vrf(tonic::Request::new(make_vrf_req(
            "vrf1", 65000, 100, 65000, 100,
        )))
        .await
        .unwrap();

        let ipv6_path = api::Path {
            family: Some(api::Family { afi: 2, safi: 1 }),
            nlri: Some(api::Nlri {
                nlri: Some(api::nlri::Nlri::Prefix(api::IpAddressPrefix {
                    prefix: "2001:db8::".to_string(),
                    prefix_len: 32,
                })),
            }),
            pattrs: vec![
                api::Attribute {
                    attr: Some(api::attribute::Attr::Origin(api::OriginAttribute {
                        origin: 0,
                    })),
                },
                api::Attribute {
                    attr: Some(api::attribute::Attr::MpReach(api::MpReachNlriAttribute {
                        family: Some(api::Family { afi: 2, safi: 1 }),
                        next_hops: vec!["::1".to_string()],
                        nlris: vec![],
                    })),
                },
            ],
            ..Default::default()
        };

        let req = tonic::Request::new(api::AddPathRequest {
            table_type: api::TableType::Vrf as i32,
            vrf_id: "vrf1".to_string(),
            path: Some(ipv6_path),
        });
        svc.add_path(req).await.unwrap();

        // AFI=2 (IPv6), SAFI=1 (unicast) — VRF view
        let dests = collect_list_path_vrf(&svc, "vrf1", 2, 1).await;
        assert_eq!(dests.len(), 1, "IPv6 VRF path must appear");

        // destination.prefix must be a plain IPv6 CIDR
        assert_eq!(
            dests[0].prefix, "2001:db8::/32",
            "expected plain IPv6 CIDR, got: {}",
            dests[0].prefix
        );

        let path = &dests[0].paths[0];

        // path NLRI must be plain IpAddressPrefix
        let nlri = path.nlri.as_ref().unwrap();
        assert!(
            matches!(nlri.nlri, Some(api::nlri::Nlri::Prefix(_))),
            "expected IpAddressPrefix NLRI for IPv6 VRF path"
        );

        // family must be IPv6 unicast (afi=2, safi=1)
        let fam = path.family.as_ref().unwrap();
        assert_eq!(fam.afi, 2, "expected AFI_IP6 (2), got {}", fam.afi);
        assert_eq!(fam.safi, 1, "expected SAFI_UNICAST (1), got {}", fam.safi);

        // EXTENDED_COMMUNITY must be absent
        assert!(
            !path
                .pattrs
                .iter()
                .any(|a| matches!(a.attr, Some(api::attribute::Attr::ExtendedCommunities(_)))),
            "EXTENDED_COMMUNITY must be stripped"
        );
    }

    #[tokio::test]
    async fn list_path_vrf_rt_isolation() {
        let svc = make_grpc_service();
        // vrf1 uses RT 65000:1; vrf2 uses RT 65000:2 — routes must not leak
        svc.add_vrf(tonic::Request::new(make_vrf_req(
            "vrf1", 65000, 1, 65000, 1,
        )))
        .await
        .unwrap();
        svc.add_vrf(tonic::Request::new(make_vrf_req(
            "vrf2", 65000, 2, 65000, 2,
        )))
        .await
        .unwrap();

        let req = tonic::Request::new(api::AddPathRequest {
            table_type: api::TableType::Vrf as i32,
            vrf_id: "vrf1".to_string(),
            path: Some(ipv4_path("10.1.0.0", 24, "10.0.0.1")),
        });
        svc.add_path(req).await.unwrap();

        let dests_vrf1 = collect_list_path_vrf(&svc, "vrf1", 1, 1).await;
        let dests_vrf2 = collect_list_path_vrf(&svc, "vrf2", 1, 1).await;

        assert_eq!(dests_vrf1.len(), 1, "vrf1 must see its own route");
        assert_eq!(dests_vrf2.len(), 0, "vrf2 must not see vrf1's route");
    }

    #[tokio::test]
    async fn adj_out_non_established_returns_empty() {
        let svc = make_grpc_service();
        let peer_addr: IpAddr = "10.0.0.2".parse().unwrap();

        svc.add_peer(tonic::Request::new(api::AddPeerRequest {
            peer: Some(api::Peer {
                conf: Some(api::PeerConf {
                    neighbor_address: peer_addr.to_string(),
                    peer_asn: 65002,
                    ..Default::default()
                }),
                ..Default::default()
            }),
        }))
        .await
        .unwrap();

        svc.add_path(tonic::Request::new(api::AddPathRequest {
            path: Some(ipv4_path("10.1.0.0", 24, "10.0.0.1")),
            ..Default::default()
        }))
        .await
        .unwrap();

        // Peer is Idle (never connected): adj-out must be empty.
        let req = tonic::Request::new(api::ListPathRequest {
            table_type: api::TableType::AdjOut as i32,
            name: peer_addr.to_string(),
            family: Some(api::Family { afi: 1, safi: 1 }),
            ..Default::default()
        });
        let dests: Vec<_> = svc
            .list_path(req)
            .await
            .unwrap()
            .into_inner()
            .collect::<Vec<_>>()
            .await
            .into_iter()
            .filter_map(|r| r.ok()?.destination)
            .collect();
        assert!(
            dests.is_empty(),
            "adj-out must be empty for a non-Established peer"
        );
    }

    #[tokio::test]
    async fn adj_out_established_returns_paths() {
        let svc = make_grpc_service();
        let peer_addr: IpAddr = "10.0.0.3".parse().unwrap();

        svc.add_peer(tonic::Request::new(api::AddPeerRequest {
            peer: Some(api::Peer {
                conf: Some(api::PeerConf {
                    neighbor_address: peer_addr.to_string(),
                    peer_asn: 65002,
                    ..Default::default()
                }),
                ..Default::default()
            }),
        }))
        .await
        .unwrap();

        svc.add_path(tonic::Request::new(api::AddPathRequest {
            path: Some(ipv4_path("10.1.0.0", 24, "10.0.0.1")),
            ..Default::default()
        }))
        .await
        .unwrap();

        // Drive the peer FSM to Established without a real TCP connection.
        {
            let global = svc.global.read().await;
            let peer = global.peers.get(&peer_addr).unwrap();
            let ctx = peer.context.lock().unwrap();
            let mut arb = ctx.conn_arbiter.lock().unwrap();
            let open = bgp::Message::Open(bgp::Open {
                as_number: 65002,
                holdtime: HoldTime::new(90).unwrap(),
                router_id: u32::from(Ipv4Addr::new(10, 0, 0, 1)),
                capability: vec![bgp::Capability::FourOctetAsNumber(65002)],
            });
            arb.process(
                crate::fsm::Role::Active,
                crate::fsm::Input::Connected(false),
            );
            arb.process(
                crate::fsm::Role::Active,
                crate::fsm::Input::MessageReceived(open),
            );
            arb.process(
                crate::fsm::Role::Active,
                crate::fsm::Input::MessageReceived(bgp::Message::Keepalive),
            );
        }

        let req = tonic::Request::new(api::ListPathRequest {
            table_type: api::TableType::AdjOut as i32,
            name: peer_addr.to_string(),
            family: Some(api::Family { afi: 1, safi: 1 }),
            ..Default::default()
        });
        let dests: Vec<_> = svc
            .list_path(req)
            .await
            .unwrap()
            .into_inner()
            .collect::<Vec<_>>()
            .await
            .into_iter()
            .filter_map(|r| r.ok()?.destination)
            .collect();
        assert_eq!(
            dests.len(),
            1,
            "adj-out must show the injected route for an Established peer"
        );

        let source = insert_list_path_test_routes(&svc, 2048, 1);
        for (only_binary, attribute_binary) in [(false, false), (false, true), (true, true)] {
            assert_list_path_backpressure(
                &svc,
                api::ListPathRequest {
                    table_type: api::TableType::AdjOut as i32,
                    name: peer_addr.to_string(),
                    enable_only_binary: only_binary,
                    enable_attribute_binary: attribute_binary,
                    ..Default::default()
                },
                &source,
                2048,
            )
            .await;
        }
    }

    // --- apply_config listen-port tests ---

    fn bare_global() -> Global {
        let (tx, _rx) = mpsc::unbounded_channel();
        let (bfd_tx, _bfd_rx) = mpsc::unbounded_channel();
        Global::new(tx, bfd_tx)
    }

    fn port_config(port: Option<i32>) -> config::BgpConfig {
        config::BgpConfig {
            global: Some(config::generate::Global {
                config: Some(config::generate::GlobalConfig {
                    r#as: Some(65001),
                    router_id: Some(std::net::Ipv4Addr::new(10, 0, 0, 1)),
                    port,
                    ..Default::default()
                }),
                ..Default::default()
            }),
            ..Default::default()
        }
    }

    #[test]
    fn apply_config_port_absent_defaults_to_179() {
        let mut g = bare_global();
        g.apply_global_config(make_tables(), &port_config(None))
            .unwrap();
        assert_eq!(g.listen_port, Some(Global::BGP_PORT));
    }

    #[test]
    fn apply_config_port_minus_one_disables_listen() {
        let mut g = bare_global();
        g.apply_global_config(make_tables(), &port_config(Some(-1)))
            .unwrap();
        assert_eq!(g.listen_port, None);
    }

    #[test]
    fn apply_config_port_valid_sets_port() {
        let mut g = bare_global();
        g.apply_global_config(make_tables(), &port_config(Some(1179)))
            .unwrap();
        assert_eq!(g.listen_port, Some(1179));
    }

    #[test]
    fn apply_config_port_zero_is_error() {
        let mut g = bare_global();
        assert!(
            g.apply_global_config(make_tables(), &port_config(Some(0)))
                .is_err()
        );
    }

    #[test]
    fn apply_config_port_out_of_range_is_error() {
        let mut g = bare_global();
        assert!(
            g.apply_global_config(make_tables(), &port_config(Some(65536)))
                .is_err()
        );
    }

    #[test]
    fn apply_config_sets_selection_options() {
        let mut g = bare_global();
        let tables = make_tables();
        let mut c = port_config(Some(-1));
        c.global.as_mut().unwrap().route_selection_options =
            Some(config::generate::RouteSelectionOptions {
                config: Some(config::generate::RouteSelectionOptionsConfig {
                    always_compare_med: Some(true),
                    external_compare_router_id: Some(true),
                    ..Default::default()
                }),
                ..Default::default()
            });
        g.apply_global_config(tables.clone(), &c).unwrap();
        let opts = tables.selection_options();
        assert!(opts.always_compare_med);
        assert!(opts.external_compare_router_id);
    }

    #[tokio::test]
    async fn start_bgp_sets_selection_options() {
        let svc = make_unstarted_grpc_service();
        let mut req = start_bgp_req(-1);
        req.get_mut()
            .global
            .as_mut()
            .unwrap()
            .route_selection_options = Some(api::RouteSelectionOptionsConfig {
            always_compare_med: true,
            external_compare_router_id: true,
            ..Default::default()
        });
        svc.start_bgp(req).await.unwrap();
        let rsp = svc
            .get_bgp(tonic::Request::new(api::GetBgpRequest {}))
            .await
            .unwrap();
        let o = rsp
            .into_inner()
            .global
            .unwrap()
            .route_selection_options
            .unwrap();
        assert!(o.always_compare_med);
        assert!(o.external_compare_router_id);
    }

    // --- start_bgp (gRPC) listen-port tests ---

    fn make_unstarted_grpc_service() -> GrpcService {
        let (active_conn_tx, _) = mpsc::unbounded_channel();
        let (bfd_tx, _bfd_rx) = mpsc::unbounded_channel();
        let (tx, _rx) = mpsc::unbounded_channel();
        let global = Arc::new(tokio::sync::RwLock::new(Global::new(tx, bfd_tx)));
        GrpcService::new(
            Arc::new(tokio::sync::Notify::new()),
            active_conn_tx,
            global,
            make_tables(),
        )
    }

    fn start_bgp_req(listen_port: i32) -> tonic::Request<api::StartBgpRequest> {
        start_bgp_req_with_addrs(listen_port, vec![])
    }

    fn start_bgp_req_with_addrs(
        listen_port: i32,
        listen_addresses: Vec<String>,
    ) -> tonic::Request<api::StartBgpRequest> {
        tonic::Request::new(api::StartBgpRequest {
            global: Some(api::Global {
                asn: 65001,
                router_id: "10.0.0.1".to_string(),
                listen_port,
                listen_addresses,
                ..Default::default()
            }),
        })
    }

    /// A local port that is free now.
    fn free_port() -> u16 {
        std::net::TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port()
    }

    #[tokio::test]
    async fn start_bgp_port_zero_defaults_to_179() {
        let svc = make_unstarted_grpc_service();
        // Binding port 179 needs privileges, so accept both results. On
        // success the default port must be used.
        if svc.start_bgp(start_bgp_req(0)).await.is_ok() {
            assert_eq!(svc.global.read().await.listen_port, Some(Global::BGP_PORT));
        }
    }

    #[tokio::test]
    async fn start_bgp_port_minus_one_disables_listen() {
        let svc = make_unstarted_grpc_service();
        svc.start_bgp(start_bgp_req(-1)).await.unwrap();
        assert_eq!(svc.global.read().await.listen_port, None);
    }

    #[tokio::test]
    async fn start_bgp_port_valid_sets_port() {
        let svc = make_unstarted_grpc_service();
        let port = free_port();
        svc.start_bgp(start_bgp_req_with_addrs(
            port as i32,
            vec!["127.0.0.1".to_string()],
        ))
        .await
        .unwrap();
        assert_eq!(svc.global.read().await.listen_port, Some(port));
    }

    #[tokio::test]
    async fn start_bgp_uses_listen_addresses() {
        let svc = make_unstarted_grpc_service();
        let port = free_port();
        svc.start_bgp(start_bgp_req_with_addrs(
            port as i32,
            vec!["127.0.0.1".to_string()],
        ))
        .await
        .unwrap();
        let global = svc.global.read().await;
        let addrs: Vec<SocketAddr> = global
            .pending_listeners
            .iter()
            .map(|(l, _)| l.local_addr().unwrap())
            .collect();
        assert_eq!(
            addrs,
            vec![SocketAddr::new(Ipv4Addr::LOCALHOST.into(), port)]
        );
    }

    #[tokio::test]
    async fn start_bgp_bind_failure_is_error() {
        // Without SO_REUSEPORT on this socket, the second bind fails with
        // EADDRINUSE.
        let busy = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = busy.local_addr().unwrap().port();
        let svc = make_unstarted_grpc_service();
        let err = svc
            .start_bgp(start_bgp_req_with_addrs(
                port as i32,
                vec!["127.0.0.1".to_string()],
            ))
            .await
            .unwrap_err();
        assert_eq!(err.code(), tonic::Code::FailedPrecondition);
        let global = svc.global.read().await;
        assert_eq!(global.asn, 0, "BGP must stay not started");
        assert_eq!(global.listen_port, None);
        assert!(global.pending_listeners.is_empty());
        drop(global);
        drop(busy);

        // The failed call must not block a retry.
        svc.start_bgp(start_bgp_req_with_addrs(
            port as i32,
            vec!["127.0.0.1".to_string()],
        ))
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn start_bgp_partial_bind_failure_closes_sockets() {
        let busy = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = busy.local_addr().unwrap().port();
        let svc = make_unstarted_grpc_service();
        // 127.0.0.2 binds, then 127.0.0.1 fails.
        assert!(
            svc.start_bgp(start_bgp_req_with_addrs(
                port as i32,
                vec!["127.0.0.2".to_string(), "127.0.0.1".to_string()],
            ))
            .await
            .is_err()
        );
        // The socket on 127.0.0.2 must be closed again.
        std::net::TcpListener::bind(("127.0.0.2", port)).unwrap();
    }

    #[test]
    fn ignorable_listen_error_only_default_ipv6_eafnosupport() {
        let eafnosupport = std::io::Error::from_raw_os_error(libc::EAFNOSUPPORT);
        let eacces = std::io::Error::from_raw_os_error(libc::EACCES);
        let v4 = SocketAddr::new(Ipv4Addr::UNSPECIFIED.into(), 179);
        let v6 = SocketAddr::new(Ipv6Addr::UNSPECIFIED.into(), 179);
        assert!(is_ignorable_listen_error(&v6, true, &eafnosupport));
        assert!(!is_ignorable_listen_error(&v6, false, &eafnosupport));
        assert!(!is_ignorable_listen_error(&v6, true, &eacces));
        assert!(!is_ignorable_listen_error(&v4, true, &eafnosupport));
    }

    #[test]
    fn listen_addrs_default_is_wildcard() {
        let (addrs, is_default) = listen_addrs(&[], 179);
        assert!(is_default);
        assert_eq!(
            addrs,
            vec![
                SocketAddr::new(Ipv4Addr::UNSPECIFIED.into(), 179),
                SocketAddr::new(Ipv6Addr::UNSPECIFIED.into(), 179),
            ]
        );
        let (addrs, is_default) = listen_addrs(&[Ipv4Addr::LOCALHOST.into()], 179);
        assert!(!is_default);
        assert_eq!(
            addrs,
            vec![SocketAddr::new(Ipv4Addr::LOCALHOST.into(), 179)]
        );
    }

    #[tokio::test]
    async fn start_bgp_port_out_of_range_is_error() {
        let svc = make_unstarted_grpc_service();
        assert!(svc.start_bgp(start_bgp_req(65536)).await.is_err());
    }

    #[tokio::test]
    async fn start_bgp_twice_is_error() {
        let svc = make_unstarted_grpc_service();
        svc.start_bgp(start_bgp_req(-1)).await.unwrap();
        assert!(svc.start_bgp(start_bgp_req(-1)).await.is_err());
    }

    // --- peer group ASN=0 validation ---

    #[test]
    fn neighbor_config_peer_group_missing_peer_as_accepted() {
        let n = config::Neighbor {
            config: Some(config::NeighborConfig {
                neighbor_address: Some("10.0.0.1".parse().unwrap()),
                peer_as: None,
                peer_group: Some("grp".to_string()),
                ..Default::default()
            }),
            ..Default::default()
        };
        let params = PeerParams::try_from(&n).unwrap();
        assert_eq!(params.expected_remote_asn, 0);
    }

    #[test]
    fn neighbor_config_peer_group_zero_peer_as_accepted() {
        let n = config::Neighbor {
            config: Some(config::NeighborConfig {
                neighbor_address: Some("10.0.0.1".parse().unwrap()),
                peer_as: Some(0),
                peer_group: Some("grp".to_string()),
                ..Default::default()
            }),
            ..Default::default()
        };
        let params = PeerParams::try_from(&n).unwrap();
        assert_eq!(params.expected_remote_asn, 0);
    }

    #[test]
    fn neighbor_config_no_peer_group_missing_peer_as_rejected() {
        let n = config::Neighbor {
            config: Some(config::NeighborConfig {
                neighbor_address: Some("10.0.0.1".parse().unwrap()),
                peer_as: None,
                peer_group: None,
                ..Default::default()
            }),
            ..Default::default()
        };
        assert!(PeerParams::try_from(&n).is_err());
    }

    #[tokio::test]
    async fn add_peer_grpc_peer_group_zero_asn_accepted() {
        let svc = make_grpc_service();
        svc.add_peer_group(tonic::Request::new(api::AddPeerGroupRequest {
            peer_group: Some(api::PeerGroup {
                conf: Some(api::PeerGroupConf {
                    peer_group_name: "grp".to_string(),
                    peer_asn: 65002,
                    ..Default::default()
                }),
                ..Default::default()
            }),
        }))
        .await
        .unwrap();

        let result = svc
            .add_peer(tonic::Request::new(api::AddPeerRequest {
                peer: Some(api::Peer {
                    conf: Some(api::PeerConf {
                        neighbor_address: "10.0.0.1".to_string(),
                        peer_asn: 0,
                        peer_group: "grp".to_string(),
                        ..Default::default()
                    }),
                    ..Default::default()
                }),
            }))
            .await;
        assert!(
            result.is_ok(),
            "peer_asn=0 in a peer group must be accepted"
        );
    }

    #[tokio::test]
    async fn add_peer_grpc_no_peer_group_zero_asn_rejected() {
        let svc = make_grpc_service();
        let result = svc
            .add_peer(tonic::Request::new(api::AddPeerRequest {
                peer: Some(api::Peer {
                    conf: Some(api::PeerConf {
                        neighbor_address: "10.0.0.1".to_string(),
                        peer_asn: 0,
                        ..Default::default()
                    }),
                    ..Default::default()
                }),
            }))
            .await;
        assert!(
            result.is_err(),
            "peer_asn=0 without a peer group must be rejected"
        );
    }

    // --- hold_time gRPC validation ---

    fn peer_with_hold_time(addr: &str, asn: u32, hold_time: u64) -> api::AddPeerRequest {
        api::AddPeerRequest {
            peer: Some(api::Peer {
                conf: Some(api::PeerConf {
                    neighbor_address: addr.to_string(),
                    peer_asn: asn,
                    ..Default::default()
                }),
                timers: Some(api::Timers {
                    config: Some(api::TimersConfig {
                        hold_time,
                        ..Default::default()
                    }),
                    ..Default::default()
                }),
                ..Default::default()
            }),
        }
    }

    fn peer_group_with_hold_time(hold_time: u64) -> api::AddPeerGroupRequest {
        api::AddPeerGroupRequest {
            peer_group: Some(api::PeerGroup {
                conf: Some(api::PeerGroupConf {
                    peer_group_name: "grp".to_string(),
                    ..Default::default()
                }),
                timers: Some(api::Timers {
                    config: Some(api::TimersConfig {
                        hold_time,
                        ..Default::default()
                    }),
                    ..Default::default()
                }),
                ..Default::default()
            }),
        }
    }

    #[tokio::test]
    async fn add_peer_hold_time_zero_accepted() {
        let svc = make_grpc_service();
        assert!(
            svc.add_peer(tonic::Request::new(peer_with_hold_time(
                "10.0.0.1", 65001, 0
            )))
            .await
            .is_ok()
        );
    }

    #[tokio::test]
    async fn add_peer_hold_time_90_accepted() {
        let svc = make_grpc_service();
        assert!(
            svc.add_peer(tonic::Request::new(peer_with_hold_time(
                "10.0.0.1", 65001, 90
            )))
            .await
            .is_ok()
        );
    }

    #[tokio::test]
    async fn add_peer_hold_time_65535_accepted() {
        let svc = make_grpc_service();
        assert!(
            svc.add_peer(tonic::Request::new(peer_with_hold_time(
                "10.0.0.1", 65001, 65535
            )))
            .await
            .is_ok()
        );
    }

    #[tokio::test]
    async fn add_peer_hold_time_1_rejected() {
        let svc = make_grpc_service();
        assert!(
            svc.add_peer(tonic::Request::new(peer_with_hold_time(
                "10.0.0.1", 65001, 1
            )))
            .await
            .is_err()
        );
    }

    #[tokio::test]
    async fn add_peer_hold_time_2_rejected() {
        let svc = make_grpc_service();
        assert!(
            svc.add_peer(tonic::Request::new(peer_with_hold_time(
                "10.0.0.1", 65001, 2
            )))
            .await
            .is_err()
        );
    }

    #[tokio::test]
    async fn add_peer_hold_time_65536_rejected() {
        let svc = make_grpc_service();
        assert!(
            svc.add_peer(tonic::Request::new(peer_with_hold_time(
                "10.0.0.1", 65001, 65536
            )))
            .await
            .is_err()
        );
    }

    #[tokio::test]
    async fn add_peer_group_hold_time_90_accepted() {
        let svc = make_grpc_service();
        assert!(
            svc.add_peer_group(tonic::Request::new(peer_group_with_hold_time(90)))
                .await
                .is_ok()
        );
    }

    #[tokio::test]
    async fn add_peer_group_hold_time_1_rejected() {
        let svc = make_grpc_service();
        assert!(
            svc.add_peer_group(tonic::Request::new(peer_group_with_hold_time(1)))
                .await
                .is_err()
        );
    }

    #[tokio::test]
    async fn add_peer_group_hold_time_65536_rejected() {
        let svc = make_grpc_service();
        assert!(
            svc.add_peer_group(tonic::Request::new(peer_group_with_hold_time(65536)))
                .await
                .is_err()
        );
    }

    // --- RPKI/BMP port validation ---

    #[tokio::test]
    async fn add_rpki_valid_port_accepted() {
        let svc = make_grpc_service();
        let result = svc
            .add_rpki(tonic::Request::new(api::AddRpkiRequest {
                address: "10.0.0.1".to_string(),
                port: 323,
                ..Default::default()
            }))
            .await;
        // May fail with AlreadyExists or succeed; either is not an InvalidArgument.
        assert!(
            result.is_ok()
                || result
                    .as_ref()
                    .err()
                    .is_some_and(|e| e.code() != tonic::Code::InvalidArgument)
        );
    }

    #[tokio::test]
    async fn add_rpki_port_zero_rejected() {
        let svc = make_grpc_service();
        let result = svc
            .add_rpki(tonic::Request::new(api::AddRpkiRequest {
                address: "10.0.0.1".to_string(),
                port: 0,
                ..Default::default()
            }))
            .await;
        assert!(result.is_err());
        assert_eq!(result.unwrap_err().code(), tonic::Code::InvalidArgument);
    }

    #[tokio::test]
    async fn add_rpki_port_65536_rejected() {
        let svc = make_grpc_service();
        let result = svc
            .add_rpki(tonic::Request::new(api::AddRpkiRequest {
                address: "10.0.0.1".to_string(),
                port: 65536,
                ..Default::default()
            }))
            .await;
        assert!(result.is_err());
        assert_eq!(result.unwrap_err().code(), tonic::Code::InvalidArgument);
    }

    #[tokio::test]
    async fn add_bmp_valid_port_accepted() {
        let svc = make_grpc_service();
        let result = svc
            .add_bmp(tonic::Request::new(api::AddBmpRequest {
                address: "10.0.0.1".to_string(),
                port: 4789,
                policy: api::add_bmp_request::MonitoringPolicy::Pre as i32,
                ..Default::default()
            }))
            .await;
        assert!(
            result.is_ok()
                || result
                    .as_ref()
                    .err()
                    .is_some_and(|e| e.code() != tonic::Code::InvalidArgument)
        );
    }

    #[tokio::test]
    async fn add_bmp_port_zero_rejected() {
        let svc = make_grpc_service();
        let result = svc
            .add_bmp(tonic::Request::new(api::AddBmpRequest {
                address: "10.0.0.1".to_string(),
                port: 0,
                policy: api::add_bmp_request::MonitoringPolicy::Pre as i32,
                ..Default::default()
            }))
            .await;
        assert!(result.is_err());
        assert_eq!(result.unwrap_err().code(), tonic::Code::InvalidArgument);
    }

    #[tokio::test]
    async fn add_bmp_port_65536_rejected() {
        let svc = make_grpc_service();
        let result = svc
            .add_bmp(tonic::Request::new(api::AddBmpRequest {
                address: "10.0.0.1".to_string(),
                port: 65536,
                policy: api::add_bmp_request::MonitoringPolicy::Pre as i32,
                ..Default::default()
            }))
            .await;
        assert!(result.is_err());
        assert_eq!(result.unwrap_err().code(), tonic::Code::InvalidArgument);
    }

    // --- remote_port validation ---

    fn peer_with_remote_port(addr: &str, asn: u32, remote_port: u32) -> api::AddPeerRequest {
        api::AddPeerRequest {
            peer: Some(api::Peer {
                conf: Some(api::PeerConf {
                    neighbor_address: addr.to_string(),
                    peer_asn: asn,
                    ..Default::default()
                }),
                transport: Some(api::Transport {
                    remote_port,
                    ..Default::default()
                }),
                ..Default::default()
            }),
        }
    }

    #[tokio::test]
    async fn add_peer_remote_port_zero_uses_default() {
        let svc = make_grpc_service();
        assert!(
            svc.add_peer(tonic::Request::new(peer_with_remote_port(
                "10.0.0.1", 65001, 0
            )))
            .await
            .is_ok()
        );
    }

    #[tokio::test]
    async fn add_peer_remote_port_179_accepted() {
        let svc = make_grpc_service();
        assert!(
            svc.add_peer(tonic::Request::new(peer_with_remote_port(
                "10.0.0.1", 65001, 179
            )))
            .await
            .is_ok()
        );
    }

    #[tokio::test]
    async fn add_peer_remote_port_65535_accepted() {
        let svc = make_grpc_service();
        assert!(
            svc.add_peer(tonic::Request::new(peer_with_remote_port(
                "10.0.0.1", 65001, 65535
            )))
            .await
            .is_ok()
        );
    }

    #[tokio::test]
    async fn add_peer_remote_port_65536_rejected() {
        let svc = make_grpc_service();
        assert!(
            svc.add_peer(tonic::Request::new(peer_with_remote_port(
                "10.0.0.1", 65001, 65536
            )))
            .await
            .is_err()
        );
    }

    // --- ttl_min validation ---

    fn peer_with_ttl_min(addr: &str, asn: u32, ttl_min: u32) -> api::AddPeerRequest {
        api::AddPeerRequest {
            peer: Some(api::Peer {
                conf: Some(api::PeerConf {
                    neighbor_address: addr.to_string(),
                    peer_asn: asn,
                    ..Default::default()
                }),
                ttl_security: Some(api::TtlSecurity {
                    enabled: true,
                    ttl_min,
                }),
                ..Default::default()
            }),
        }
    }

    fn peer_group_with_ttl_min(name: &str, ttl_min: u32) -> api::AddPeerGroupRequest {
        api::AddPeerGroupRequest {
            peer_group: Some(api::PeerGroup {
                conf: Some(api::PeerGroupConf {
                    peer_group_name: name.to_string(),
                    ..Default::default()
                }),
                ttl_security: Some(api::TtlSecurity {
                    enabled: true,
                    ttl_min,
                }),
                ..Default::default()
            }),
        }
    }

    #[tokio::test]
    async fn add_peer_ttl_min_255_accepted() {
        let svc = make_grpc_service();
        assert!(
            svc.add_peer(tonic::Request::new(peer_with_ttl_min(
                "10.0.0.1", 65001, 255
            )))
            .await
            .is_ok()
        );
    }

    #[tokio::test]
    async fn add_peer_ttl_min_1_accepted() {
        let svc = make_grpc_service();
        assert!(
            svc.add_peer(tonic::Request::new(peer_with_ttl_min("10.0.0.1", 65001, 1)))
                .await
                .is_ok()
        );
    }

    #[tokio::test]
    async fn add_peer_ttl_min_0_accepted() {
        let svc = make_grpc_service();
        assert!(
            svc.add_peer(tonic::Request::new(peer_with_ttl_min("10.0.0.1", 65001, 0)))
                .await
                .is_ok()
        );
    }

    #[tokio::test]
    async fn add_peer_ttl_min_256_rejected() {
        let svc = make_grpc_service();
        assert!(
            svc.add_peer(tonic::Request::new(peer_with_ttl_min(
                "10.0.0.1", 65001, 256
            )))
            .await
            .is_err()
        );
    }

    #[tokio::test]
    async fn add_peer_group_ttl_min_255_accepted() {
        let svc = make_grpc_service();
        assert!(
            svc.add_peer_group(tonic::Request::new(peer_group_with_ttl_min("g", 255)))
                .await
                .is_ok()
        );
    }

    #[tokio::test]
    async fn add_peer_group_ttl_min_256_rejected() {
        let svc = make_grpc_service();
        assert!(
            svc.add_peer_group(tonic::Request::new(peer_group_with_ttl_min("g", 256)))
                .await
                .is_err()
        );
    }

    // --- graceful_restart restart_time validation ---

    fn peer_with_gr_restart_time(addr: &str, asn: u32, restart_time: u32) -> api::AddPeerRequest {
        api::AddPeerRequest {
            peer: Some(api::Peer {
                conf: Some(api::PeerConf {
                    neighbor_address: addr.to_string(),
                    peer_asn: asn,
                    ..Default::default()
                }),
                graceful_restart: Some(api::GracefulRestart {
                    enabled: true,
                    restart_time,
                    ..Default::default()
                }),
                ..Default::default()
            }),
        }
    }

    fn peer_group_with_gr_restart_time(name: &str, restart_time: u32) -> api::AddPeerGroupRequest {
        api::AddPeerGroupRequest {
            peer_group: Some(api::PeerGroup {
                conf: Some(api::PeerGroupConf {
                    peer_group_name: name.to_string(),
                    ..Default::default()
                }),
                graceful_restart: Some(api::GracefulRestart {
                    enabled: true,
                    restart_time,
                    ..Default::default()
                }),
                ..Default::default()
            }),
        }
    }

    #[tokio::test]
    async fn add_peer_gr_restart_time_4095_accepted() {
        let svc = make_grpc_service();
        assert!(
            svc.add_peer(tonic::Request::new(peer_with_gr_restart_time(
                "10.0.0.1", 65001, 4095
            )))
            .await
            .is_ok()
        );
    }

    #[tokio::test]
    async fn add_peer_gr_restart_time_0_accepted() {
        let svc = make_grpc_service();
        assert!(
            svc.add_peer(tonic::Request::new(peer_with_gr_restart_time(
                "10.0.0.1", 65001, 0
            )))
            .await
            .is_ok()
        );
    }

    #[tokio::test]
    async fn add_peer_gr_restart_time_4096_rejected() {
        let svc = make_grpc_service();
        assert!(
            svc.add_peer(tonic::Request::new(peer_with_gr_restart_time(
                "10.0.0.1", 65001, 4096
            )))
            .await
            .is_err()
        );
    }

    #[tokio::test]
    async fn add_peer_group_gr_restart_time_4095_accepted() {
        let svc = make_grpc_service();
        assert!(
            svc.add_peer_group(tonic::Request::new(peer_group_with_gr_restart_time(
                "g", 4095
            )))
            .await
            .is_ok()
        );
    }

    #[tokio::test]
    async fn add_peer_group_gr_restart_time_4096_rejected() {
        let svc = make_grpc_service();
        assert!(
            svc.add_peer_group(tonic::Request::new(peer_group_with_gr_restart_time(
                "g", 4096
            )))
            .await
            .is_err()
        );
    }

    // --- LLGR stale_time validation ---

    fn ipv4_unicast_family() -> api::Family {
        api::Family {
            afi: api::family::Afi::Ip as i32,
            safi: api::family::Safi::Unicast as i32,
        }
    }

    fn peer_with_llgr_stale_time(addr: &str, asn: u32, stale_time: u32) -> api::AddPeerRequest {
        api::AddPeerRequest {
            peer: Some(api::Peer {
                conf: Some(api::PeerConf {
                    neighbor_address: addr.to_string(),
                    peer_asn: asn,
                    ..Default::default()
                }),
                afi_safis: vec![api::AfiSafi {
                    config: Some(api::AfiSafiConfig {
                        family: Some(ipv4_unicast_family()),
                        ..Default::default()
                    }),
                    long_lived_graceful_restart: Some(api::LongLivedGracefulRestart {
                        config: Some(api::LongLivedGracefulRestartConfig {
                            enabled: true,
                            restart_time: stale_time,
                        }),
                        ..Default::default()
                    }),
                    ..Default::default()
                }],
                ..Default::default()
            }),
        }
    }

    #[tokio::test]
    async fn add_peer_llgr_stale_time_max_accepted() {
        let svc = make_grpc_service();
        assert!(
            svc.add_peer(tonic::Request::new(peer_with_llgr_stale_time(
                "10.0.0.1", 65001, 0xFF_FFFF
            )))
            .await
            .is_ok()
        );
    }

    #[tokio::test]
    async fn add_peer_llgr_stale_time_overflow_rejected() {
        let svc = make_grpc_service();
        assert!(
            svc.add_peer(tonic::Request::new(peer_with_llgr_stale_time(
                "10.0.0.1", 65001, 0x100_0000
            )))
            .await
            .is_err()
        );
    }

    // --- auth_password length validation ---

    fn peer_with_auth_password(addr: &str, asn: u32, password: &str) -> api::AddPeerRequest {
        api::AddPeerRequest {
            peer: Some(api::Peer {
                conf: Some(api::PeerConf {
                    neighbor_address: addr.to_string(),
                    peer_asn: asn,
                    auth_password: password.to_string(),
                    ..Default::default()
                }),
                ..Default::default()
            }),
        }
    }

    fn peer_group_with_auth_password(name: &str, password: &str) -> api::AddPeerGroupRequest {
        api::AddPeerGroupRequest {
            peer_group: Some(api::PeerGroup {
                conf: Some(api::PeerGroupConf {
                    peer_group_name: name.to_string(),
                    auth_password: password.to_string(),
                    ..Default::default()
                }),
                ..Default::default()
            }),
        }
    }

    #[tokio::test]
    async fn add_peer_auth_password_80_bytes_accepted() {
        let svc = make_grpc_service();
        assert!(
            svc.add_peer(tonic::Request::new(peer_with_auth_password(
                "10.0.0.1",
                65001,
                &"a".repeat(80)
            )))
            .await
            .is_ok()
        );
    }

    #[tokio::test]
    async fn add_peer_auth_password_81_bytes_rejected() {
        let svc = make_grpc_service();
        assert!(
            svc.add_peer(tonic::Request::new(peer_with_auth_password(
                "10.0.0.1",
                65001,
                &"a".repeat(81)
            )))
            .await
            .is_err()
        );
    }

    #[tokio::test]
    async fn add_peer_group_auth_password_80_bytes_accepted() {
        let svc = make_grpc_service();
        assert!(
            svc.add_peer_group(tonic::Request::new(peer_group_with_auth_password(
                "g",
                &"a".repeat(80)
            )))
            .await
            .is_ok()
        );
    }

    #[tokio::test]
    async fn add_peer_group_auth_password_81_bytes_rejected() {
        let svc = make_grpc_service();
        assert!(
            svc.add_peer_group(tonic::Request::new(peer_group_with_auth_password(
                "g",
                &"a".repeat(81)
            )))
            .await
            .is_err()
        );
    }

    // --- multihop_ttl validation ---

    fn peer_with_multihop_ttl(addr: &str, asn: u32, ttl: u32) -> api::AddPeerRequest {
        api::AddPeerRequest {
            peer: Some(api::Peer {
                conf: Some(api::PeerConf {
                    neighbor_address: addr.to_string(),
                    peer_asn: asn,
                    ..Default::default()
                }),
                ebgp_multihop: Some(api::EbgpMultihop {
                    enabled: true,
                    multihop_ttl: ttl,
                }),
                ..Default::default()
            }),
        }
    }

    fn peer_group_with_multihop_ttl(name: &str, ttl: u32) -> api::AddPeerGroupRequest {
        api::AddPeerGroupRequest {
            peer_group: Some(api::PeerGroup {
                conf: Some(api::PeerGroupConf {
                    peer_group_name: name.to_string(),
                    ..Default::default()
                }),
                ebgp_multihop: Some(api::EbgpMultihop {
                    enabled: true,
                    multihop_ttl: ttl,
                }),
                ..Default::default()
            }),
        }
    }

    #[tokio::test]
    async fn add_peer_multihop_ttl_255_accepted() {
        let svc = make_grpc_service();
        assert!(
            svc.add_peer(tonic::Request::new(peer_with_multihop_ttl(
                "10.0.0.1", 65001, 255
            )))
            .await
            .is_ok()
        );
    }

    #[tokio::test]
    async fn add_peer_multihop_ttl_256_rejected() {
        let svc = make_grpc_service();
        assert!(
            svc.add_peer(tonic::Request::new(peer_with_multihop_ttl(
                "10.0.0.1", 65001, 256
            )))
            .await
            .is_err()
        );
    }

    #[tokio::test]
    async fn add_peer_group_multihop_ttl_255_accepted() {
        let svc = make_grpc_service();
        assert!(
            svc.add_peer_group(tonic::Request::new(peer_group_with_multihop_ttl("g", 255)))
                .await
                .is_ok()
        );
    }

    #[tokio::test]
    async fn add_peer_group_multihop_ttl_256_rejected() {
        let svc = make_grpc_service();
        assert!(
            svc.add_peer_group(tonic::Request::new(peer_group_with_multihop_ttl("g", 256)))
                .await
                .is_err()
        );
    }
    mod extended_nexthop {
        use super::*;
        use tokio::io::AsyncReadExt;

        fn frame(kind: u8, body: &[u8]) -> Vec<u8> {
            let mut wire = vec![0xff; 16];
            wire.extend_from_slice(&((19 + body.len()) as u16).to_be_bytes());
            wire.push(kind);
            wire.extend_from_slice(body);
            wire
        }

        async fn read_frame(stream: &mut TcpStream) -> Vec<u8> {
            let mut header = [0; 19];
            stream.read_exact(&mut header).await.unwrap();
            let len = u16::from_be_bytes([header[16], header[17]]) as usize;
            let mut wire = header.to_vec();
            wire.resize(len, 0);
            stream.read_exact(&mut wire[19..]).await.unwrap();
            wire
        }

        fn update(attrs: &[u8], reach: &[u8], withdrawn: &[u8]) -> Vec<u8> {
            let mut body = (withdrawn.len() as u16).to_be_bytes().to_vec();
            body.extend_from_slice(withdrawn);
            body.extend_from_slice(&(attrs.len() as u16).to_be_bytes());
            body.extend_from_slice(attrs);
            body.extend_from_slice(reach);
            frame(2, &body)
        }

        async fn wait_prefixes(tables: &TableHandle, peer: IpAddr, expected: u64) {
            tokio::time::timeout(Duration::from_secs(5), async {
                loop {
                    let stats = tables.collect_peer_stats(&[peer]);
                    if stats
                        .get(&peer)
                        .and_then(|s| s.get(&Family::IPV4))
                        .is_some_and(|s| s.received == expected && s.accepted == expected)
                    {
                        break;
                    }
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
            })
            .await
            .expect("peer route counters did not converge");
        }

        #[tokio::test]
        async fn ipv4_session_receives_ipv6_nexthop_without_remote_capability() {
            for role in [crate::fsm::Role::Active, crate::fsm::Role::Passive] {
                let global = make_global();
                let tables = make_tables();
                let (mut client, server) = loopback_pair().await;
                let peer_addr = client.local_addr().unwrap().ip();
                {
                    let mut g = global.write().await;
                    g.asn = 65001;
                    g.router_id = "192.0.2.1".parse().unwrap();
                    let mut params = default_peer_params(peer_addr);
                    params.local_asn = 65001;
                    params.expected_remote_asn = 65001;
                    params.passive = true; // Do not initiate retries after test teardown.
                    params.families.insert(Family::IPV4, 0);
                    g.add_peer(params, None).unwrap();
                }
                let session = accept_connection(&global, &tables, server, role)
                    .await
                    .unwrap();
                let (active_tx, _active_rx) = mpsc::unbounded_channel();
                let task = tokio::spawn(session.run(global.clone(), active_tx));

                tokio::time::timeout(Duration::from_secs(5), async {
                    let open = bgp::PeerCodec::new()
                        .parse_message(&read_frame(&mut client).await)
                        .unwrap();
                    let bgp::ParsedMessage::Open(open) = open else {
                        panic!("expected OPEN")
                    };
                    assert!(
                        open.capability.iter().any(|c| matches!(c,
                            packet::Capability::ExtendedNexthop(tuples)
                                if tuples.contains(&(Family::IPV4, Family::AFI_IP6))
                        )),
                        "{role:?}: advertise RFC 8950 on IPv4 transport"
                    );

                    // The peer advertises IPv4 + AS4, but no Extended Nexthop
                    // capability. Our advertisement alone permits it to send us an
                    // IPv6 next hop; its advertisement would govern the reverse direction.
                    let remote_open = bgp::Message::Open(bgp::Open {
                        as_number: 65001,
                        holdtime: HoldTime::new(90).unwrap(),
                        router_id: u32::from("192.0.2.2".parse::<Ipv4Addr>().unwrap()),
                        capability: vec![
                            packet::Capability::MultiProtocol(Family::IPV4),
                            packet::Capability::FourOctetAsNumber(65001),
                        ],
                    });
                    let mut wire = bytes::BytesMut::new();
                    bgp::PeerCodec::new()
                        .encode_to(&remote_open, &mut wire)
                        .unwrap();
                    client.write_all(&wire).await.unwrap();
                    assert_eq!(read_frame(&mut client).await[18], 4); // KEEPALIVE
                    client.write_all(&frame(4, &[])).await.unwrap();
                })
                .await
                .expect("BGP handshake timed out");

                let next_hop: Ipv6Addr = "2001:db8::1234".parse().unwrap();
                // Hand-built wire fixture, independent of RustyBGP's UPDATE encoder.
                let mut common = vec![0x40, 1, 1, 0, 0x40, 2, 6, 2, 1];
                common.extend_from_slice(&65002u32.to_be_bytes());
                common.extend_from_slice(&[0x40, 5, 4, 0, 0, 0, 100]);
                let prefixes = [24, 198, 51, 100, 24, 203, 0, 113];
                let mut mp = vec![0, 1, 1, 16];
                mp.extend_from_slice(&next_hop.octets());
                mp.push(0);
                mp.extend_from_slice(&prefixes);
                let mut attrs = common.clone();
                attrs.extend_from_slice(&[0x80, 14, mp.len() as u8]);
                attrs.extend(mp);
                client.write_all(&update(&attrs, &[], &[])).await.unwrap();
                wait_prefixes(&tables, peer_addr, 2).await;
                let routes = tables.collect_paths(
                    table::TableQuery::AdjIn(peer_addr),
                    Family::IPV4,
                    vec![],
                    true,
                );
                assert_eq!(routes.len(), 2);
                for route in &routes {
                    assert_eq!(route.paths[0].nexthop, Some(bgp::Nexthop::V6(next_hop)));
                }
                let g = global.read().await;
                let peer: api::Peer = (&g.peers[&peer_addr].view(false)).into();
                assert!(
                    peer.state
                        .unwrap()
                        .local_cap
                        .iter()
                        .any(|c| matches!(c.cap, Some(api::capability::Cap::ExtendedNexthop(_))))
                );
                drop(g);

                // Legacy IPv4 NEXT_HOP announcements coexist on the same session.
                common.extend_from_slice(&[0x40, 3, 4, 192, 0, 2, 1]);
                let legacy = [24, 192, 0, 2];
                client
                    .write_all(&update(&common, &legacy, &[]))
                    .await
                    .unwrap();
                wait_prefixes(&tables, peer_addr, 3).await;

                let mut withdrawn = vec![0x80, 15, (3 + prefixes.len()) as u8, 0, 1, 1];
                withdrawn.extend(prefixes);
                client
                    .write_all(&update(&withdrawn, &[], &[]))
                    .await
                    .unwrap();
                wait_prefixes(&tables, peer_addr, 1).await;
                client.write_all(&update(&[], &[], &legacy)).await.unwrap();
                wait_prefixes(&tables, peer_addr, 0).await;
                drop(client);
                tokio::time::timeout(Duration::from_secs(5), task)
                    .await
                    .unwrap()
                    .unwrap();
            }
        }
    }
}

#[cfg(test)]
mod as_loop_tests {
    use super::*;

    fn as_path_attr(asns: &[u32]) -> bgp::Attribute {
        let mut data = Vec::new();
        data.push(bgp::Attribute::AS_PATH_TYPE_SEQ);
        data.push(asns.len() as u8);
        for asn in asns {
            data.extend_from_slice(&asn.to_be_bytes());
        }
        bgp::Attribute::new_with_bin(bgp::Attribute::AS_PATH, data).unwrap()
    }

    fn make_attr(asns: &[u32]) -> Arc<bgp::PathAttributes> {
        Arc::new(packet::PathAttributes::new(vec![as_path_attr(asns)]))
    }

    #[test]
    fn loop_detected_when_local_asn_in_path() {
        assert!(is_as_loop(&make_attr(&[65001, 65002]), 65001, 0));
    }

    #[test]
    fn no_loop_when_not_in_path() {
        assert!(!is_as_loop(&make_attr(&[65002, 65003]), 65001, 0));
    }

    #[test]
    fn confederation_loop_detected() {
        assert!(is_as_loop(&make_attr(&[65000, 65001]), 65001, 65000));
    }

    #[test]
    fn confederation_id_equal_to_local_asn_not_double_checked() {
        // When confederation_id == local_asn, the confederation check is skipped
        // (it would be redundant with the local_asn check).
        assert!(!is_as_loop(&make_attr(&[65002]), 65001, 65001));
    }

    #[test]
    fn no_as_path_attr_is_not_a_loop() {
        let attr = Arc::new(packet::PathAttributes::new(vec![
            bgp::Attribute::new_with_value(bgp::Attribute::ORIGIN, 0).unwrap(),
        ]));
        assert!(!is_as_loop(&attr, 65001, 0));
    }
}

#[cfg(test)]
mod local_pref_tests {
    use super::*;

    fn attr_with_codes(codes: &[u8]) -> Arc<packet::PathAttributes> {
        Arc::new(
            codes
                .iter()
                .map(|&code| packet::Attribute::new_with_value(code, 0).unwrap())
                .collect(),
        )
    }

    #[test]
    fn injects_default_when_absent() {
        let attr = attr_with_codes(&[packet::Attribute::ORIGIN]);
        let result = inject_local_pref_if_absent(attr);
        let lp = result
            .iter()
            .find(|a| a.code() == packet::Attribute::LOCAL_PREF);
        assert!(lp.is_some());
        assert_eq!(
            lp.unwrap().value().unwrap(),
            packet::Attribute::DEFAULT_LOCAL_PREF
        );
    }

    #[test]
    fn preserves_existing_local_pref() {
        let attr = Arc::new(packet::PathAttributes::new(vec![
            packet::Attribute::new_with_value(packet::Attribute::ORIGIN, 0).unwrap(),
            packet::Attribute::new_with_value(packet::Attribute::LOCAL_PREF, 200).unwrap(),
        ]));
        let result = inject_local_pref_if_absent(Arc::clone(&attr));
        assert!(Arc::ptr_eq(&result, &attr), "must return the same Arc");
        let lp = result
            .iter()
            .find(|a| a.code() == packet::Attribute::LOCAL_PREF);
        assert_eq!(lp.unwrap().value().unwrap(), 200);
    }

    #[test]
    fn insertion_preserves_attribute_order() {
        // ORIGIN(1), AS_PATH(2) — LOCAL_PREF(5) must be inserted in code order.
        let attr = attr_with_codes(&[packet::Attribute::ORIGIN, packet::Attribute::AS_PATH]);
        let result = inject_local_pref_if_absent(attr);
        let codes: Vec<u8> = result.iter().map(|a| a.code()).collect();
        assert!(
            codes.windows(2).all(|w| w[0] <= w[1]),
            "attributes out of order: {codes:?}"
        );
        assert!(codes.contains(&packet::Attribute::LOCAL_PREF));
    }

    #[test]
    fn no_allocation_when_already_present() {
        // Arc::ptr_eq confirms inject_local_pref_if_absent returns the original Arc.
        let attr = Arc::new(packet::PathAttributes::new(vec![
            packet::Attribute::new_with_value(packet::Attribute::LOCAL_PREF, 100).unwrap(),
        ]));
        let result = inject_local_pref_if_absent(Arc::clone(&attr));
        assert!(Arc::ptr_eq(&result, &attr));
    }
}

#[cfg(test)]
mod llgr_community_tests {
    use super::*;

    const LLGR_STALE: u32 = 0xffff_0006;

    fn community_attr(vals: &[u32]) -> packet::Attribute {
        let bin: Vec<u8> = vals.iter().flat_map(|v| v.to_be_bytes()).collect();
        packet::Attribute::new_with_bin(packet::Attribute::COMMUNITY, bin).unwrap()
    }

    fn has_community(attr: &Arc<packet::PathAttributes>, val: u32) -> bool {
        attr.iter()
            .find(|a| a.code() == packet::Attribute::COMMUNITY)
            .and_then(|a| a.binary())
            .is_some_and(|bin| {
                bin.chunks(4)
                    .any(|c| c.try_into().ok().map(u32::from_be_bytes) == Some(val))
            })
    }

    #[test]
    fn adds_community_when_none_present() {
        let attr = Arc::new(packet::PathAttributes::new(vec![
            packet::Attribute::new_with_value(packet::Attribute::ORIGIN, 0).unwrap(),
        ]));
        let result = with_llgr_stale_community(&attr);
        assert!(has_community(&result, LLGR_STALE));
    }

    #[test]
    fn appends_to_existing_community() {
        const OTHER: u32 = 0x0001_0002;
        let attr = Arc::new(packet::PathAttributes::new(vec![community_attr(&[OTHER])]));
        let result = with_llgr_stale_community(&attr);
        assert!(has_community(&result, LLGR_STALE));
        assert!(
            has_community(&result, OTHER),
            "existing community must be preserved"
        );
    }

    #[test]
    fn no_duplicate_when_already_tagged() {
        let attr = Arc::new(packet::PathAttributes::new(vec![community_attr(&[
            LLGR_STALE,
        ])]));
        let result = with_llgr_stale_community(&attr);
        assert!(Arc::ptr_eq(&result, &attr), "must return original Arc");
        let count = result
            .iter()
            .find(|a| a.code() == packet::Attribute::COMMUNITY)
            .and_then(|a| a.binary())
            .map(|bin| bin.chunks(4).count())
            .unwrap_or(0);
        assert_eq!(count, 1, "community must appear exactly once");
    }
}
