// Copyright (C) 2019-2021 The RustyBGP Authors.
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

//! Pure Sans-IO BGP session state machine.
//!
//! This module contains no async code, no tokio dependencies, and no global
//! state access. It processes [`Input`] events and returns [`Output`] actions
//! that an I/O driver (the `Handler` in `event.rs`) translates into real I/O.

use fnv::FnvHashMap;
use rustybgp_packet::bgp::{self, Capability, Family, HoldTime};

/// Initial hold timer value for OpenSent (RFC 4271 §8.2.2 suggests 4 minutes).
const INITIAL_HOLD_SECS: u64 = 240;

/// BGP session states (RFC 4271 §8.2.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum State {
    Idle,
    Connect,
    Active,
    OpenSent,
    OpenConfirm,
    Established,
}

impl From<State> for u8 {
    fn from(s: State) -> Self {
        match s {
            State::Idle => 0,
            State::Connect => 1,
            State::Active => 2,
            State::OpenSent => 3,
            State::OpenConfirm => 4,
            State::Established => 5,
        }
    }
}

impl TryFrom<u8> for State {
    type Error = u8;
    fn try_from(v: u8) -> Result<Self, u8> {
        match v {
            0 => Ok(State::Idle),
            1 => Ok(State::Connect),
            2 => Ok(State::Active),
            3 => Ok(State::OpenSent),
            4 => Ok(State::OpenConfirm),
            5 => Ok(State::Established),
            _ => Err(v),
        }
    }
}

/// Events fed into the session FSM.
// MessageReceived carries bgp::Message which is large due to Update's Vec fields.
// Those fields are already heap-allocated; boxing here would only add an extra
// allocation per received message.
#[allow(clippy::large_enum_variant)]
pub(crate) enum Input {
    /// TCP connection established; start the OPEN exchange.
    /// The bool indicates whether the local speaker is currently the restarting
    /// speaker (R-bit in the GR capability of the OPEN).
    Connected(bool),
    /// A complete BGP message was received from the peer (post-validation).
    MessageReceived(bgp::Message),
    /// The keepalive timer fired (send direction: we may need to send KEEPALIVE).
    KeepaliveTimerExpired,
    /// The hold timer fired (receive direction: remote has been silent too long).
    HoldTimerExpired,
    /// TCP stream closed or I/O error detected by the driver.
    Disconnected,
    /// Administrative shutdown (disable_peer / shutdown_peer).
    AdminShutdown,
    /// An UPDATE message was sent to the peer; reset the keepalive timer.
    UpdateSent,
}

/// Actions the I/O driver should perform.
pub(crate) enum Output {
    /// Send a BGP message on the wire.
    SendMessage(bgp::Message),
    /// Arm or re-arm the keepalive timer (send direction, seconds).
    /// Zero disarms the timer.
    SetKeepaliveTimer(u64),
    /// Arm or re-arm the hold timer (receive direction, seconds).
    /// Zero disarms the timer.
    SetHoldTimer(u64),
    /// Codec configured from the negotiated capabilities. The driver should
    /// replace its PeerCodec with this.
    SessionNegotiated(bgp::PeerCodec),
    /// The session reached Established. The driver should register the peer
    /// as a route source, populate initial routes, etc.
    SessionEstablished {
        remote_asn: u32,
        remote_id: u32,
        remote_holdtime: u16,
        remote_capabilities: Vec<Capability>,
        effective_max: FnvHashMap<Family, usize>,
    },
    /// The session is shutting down. If a NOTIFICATION should be sent before
    /// closing the connection, it is provided as the second field.
    SessionDown(SessionDownReason, Option<bgp::Message>),
    /// The FSM state changed. The driver should update any shared state
    /// (e.g., `Arc<PeerState>`).
    StateChanged(State),
    /// Peer requested route refresh for the given family (RFC 2918).
    /// The driver should re-advertise its full RIB-Out for that family.
    RouteRefresh(Family),
}

/// Reason the session is going down.
#[derive(Clone)]
pub(crate) enum SessionDownReason {
    HoldTimerExpired,
    /// Peer sent a NOTIFICATION message.
    RemoteNotification(bgp::Message),
    /// We sent a NOTIFICATION message (e.g. parse error, capability mismatch).
    LocalNotification(bgp::Message),
    FsmError,
    AdminShutdown,
    IoError,
}

/// NOTIFICATION for a message received in a state that does not expect it.
/// RFC 6608 §4 assigns subcodes 1/2/3 for OpenSent/OpenConfirm/Established;
/// any other state reports 0 (Unspecified Error).
fn fsm_error(state: State) -> bgp::Message {
    let subcode = match state {
        State::OpenSent => 1,
        State::OpenConfirm => 2,
        State::Established => 3,
        State::Idle | State::Connect | State::Active => 0,
    };
    bgp::Message::Notification(rustybgp_packet::Notification::FsmUnexpectedState { subcode })
}

/// Pure BGP connection state machine.
///
/// Holds all negotiation state for a single BGP connection. Has no I/O
/// dependencies — processes [`Input`] events and returns [`Output`] actions.
pub(crate) struct Connection {
    state: State,
    local_asn: u32,
    local_router_id: u32,
    local_holdtime: u64,
    local_cap: Vec<Capability>,
    expected_remote_asn: u32,

    // Populated after OPEN received
    remote_asn: u32,
    remote_id: u32,
    remote_holdtime: u16,
    remote_cap: Vec<Capability>,
    negotiated_holdtime: u64,
    keepalive_interval: u64,
}

impl Connection {
    fn new(
        local_asn: u32,
        local_router_id: u32,
        local_cap: Vec<Capability>,
        local_holdtime: u64,
        expected_remote_asn: u32,
    ) -> Self {
        Connection {
            state: State::Idle,
            local_asn,
            local_router_id,
            local_holdtime,
            local_cap,
            expected_remote_asn,
            remote_asn: 0,
            remote_id: 0,
            remote_holdtime: 0,
            remote_cap: Vec::new(),
            negotiated_holdtime: 0,
            keepalive_interval: 0,
        }
    }

    fn state(&self) -> State {
        self.state
    }

    #[cfg(test)]
    fn negotiated_holdtime(&self) -> u64 {
        self.negotiated_holdtime
    }

    fn remote_id(&self) -> u32 {
        self.remote_id
    }

    /// Process an input event and return actions for the I/O driver.
    fn process(&mut self, input: Input) -> Vec<Output> {
        match input {
            Input::Connected(_) => self.on_connected(),
            Input::MessageReceived(msg) => self.on_message(msg),
            Input::KeepaliveTimerExpired => self.on_keepalive_timer_expired(),
            Input::HoldTimerExpired => self.on_hold_timer_expired(),
            Input::Disconnected => self.on_disconnected(),
            Input::AdminShutdown => self.on_admin_shutdown(),
            Input::UpdateSent => self.on_update_sent(),
        }
    }

    fn on_connected(&mut self) -> Vec<Output> {
        let open = bgp::Message::Open(bgp::Open {
            as_number: self.local_asn,
            holdtime: HoldTime::new(self.local_holdtime as u16).unwrap_or(HoldTime::DISABLED),
            router_id: self.local_router_id,
            capability: self.local_cap.clone(),
        });
        self.state = State::OpenSent;
        let mut out = vec![
            Output::SendMessage(open),
            Output::StateChanged(State::OpenSent),
        ];
        // RFC 4271 §8.2.2: start hold timer with a large value in OpenSent.
        if self.local_holdtime != 0 {
            out.push(Output::SetHoldTimer(INITIAL_HOLD_SECS));
        }
        out
    }

    fn on_message(&mut self, msg: bgp::Message) -> Vec<Output> {
        match msg {
            bgp::Message::Open(open) => self.on_open(open),
            bgp::Message::Keepalive => self.on_keepalive(),
            bgp::Message::Update(_) => self.on_update(),
            bgp::Message::Notification(err) => self.on_notification(err),
            bgp::Message::RouteRefresh { family } => self.on_route_refresh(family),
        }
    }

    fn on_open(&mut self, open: bgp::Open) -> Vec<Output> {
        if self.state != State::OpenSent {
            let notif = fsm_error(self.state);
            return vec![Output::SessionDown(
                SessionDownReason::LocalNotification(notif.clone()),
                Some(notif),
            )];
        }

        let mut out = Vec::new();

        // Validate ASN if pre-configured
        if self.expected_remote_asn != 0 && self.expected_remote_asn != open.as_number {
            let notif = bgp::Message::Notification(rustybgp_packet::Notification::OpenBadPeerAs);
            out.push(Output::SessionDown(
                SessionDownReason::LocalNotification(notif.clone()),
                Some(notif),
            ));
            return out;
        }

        // RFC 6286 2.2: "If the BGP Identifier field of the OPEN message is
        // zero, or if it is the same as the BGP Identifier of the local BGP
        // speaker and the message is from an internal peer, then the Error
        // Subcode is set to "Bad BGP Identifier"." The zero check is done
        // when the OPEN is decoded. Like BIRD and FRR, a peer is internal
        // only when its AS equals the AS in our OPEN, so confederation
        // peers in another member AS are not checked. RFC 6286 3 says the
        // whole confederation is one AS for the AS-wide unique identifier;
        // we do not apply that to this check.
        if open.as_number == self.local_asn && open.router_id == self.local_router_id {
            let notif =
                bgp::Message::Notification(rustybgp_packet::Notification::OpenBadBgpIdentifier);
            out.push(Output::SessionDown(
                SessionDownReason::LocalNotification(notif.clone()),
                Some(notif),
            ));
            return out;
        }

        // Store remote parameters
        self.remote_asn = open.as_number;
        self.remote_id = open.router_id;
        self.remote_holdtime = open.holdtime.seconds();
        self.remote_cap = open.capability.clone();

        // Send KEEPALIVE in response to OPEN
        out.push(Output::SendMessage(bgp::Message::Keepalive));

        out.push(Output::SessionNegotiated(bgp::PeerCodec::negotiate(
            &self.local_cap,
            &open.capability,
        )));

        // Negotiate holdtime
        self.negotiated_holdtime = std::cmp::min(self.local_holdtime, self.remote_holdtime as u64);
        // RFC 4271 §4.4: a negotiated hold time of zero means KEEPALIVE
        // messages MUST NOT be sent and the hold timer is not run. A zero
        // value disarms both timers (including the OpenSent hold timer).
        self.keepalive_interval = self.negotiated_holdtime / 3;
        out.push(Output::SetKeepaliveTimer(self.keepalive_interval));
        out.push(Output::SetHoldTimer(self.negotiated_holdtime));

        // Transition to OpenConfirm
        self.state = State::OpenConfirm;
        out.push(Output::StateChanged(State::OpenConfirm));

        out
    }

    fn on_keepalive(&mut self) -> Vec<Output> {
        match self.state {
            State::OpenConfirm => {
                self.state = State::Established;
                let mut out = self.restart_hold_timer();
                out.extend([
                    Output::SessionEstablished {
                        remote_asn: self.remote_asn,
                        remote_id: self.remote_id,
                        remote_holdtime: self.remote_holdtime,
                        remote_capabilities: std::mem::take(&mut self.remote_cap),
                        effective_max: FnvHashMap::default(),
                    },
                    Output::StateChanged(State::Established),
                ]);
                out
            }
            State::Established => self.restart_hold_timer(),
            _ => {
                let notif = fsm_error(self.state);
                vec![Output::SessionDown(
                    SessionDownReason::LocalNotification(notif.clone()),
                    Some(notif),
                )]
            }
        }
    }

    fn on_update(&mut self) -> Vec<Output> {
        if self.state != State::Established {
            let notif = fsm_error(self.state);
            return vec![Output::SessionDown(
                SessionDownReason::LocalNotification(notif.clone()),
                Some(notif),
            )];
        }
        self.restart_hold_timer()
    }

    /// Re-arm the hold timer after a KEEPALIVE or UPDATE was received.
    /// Nothing to do when the negotiated hold time is zero (timer disabled).
    fn restart_hold_timer(&self) -> Vec<Output> {
        if self.negotiated_holdtime == 0 {
            Vec::new()
        } else {
            vec![Output::SetHoldTimer(self.negotiated_holdtime)]
        }
    }

    fn on_notification(&mut self, err: rustybgp_packet::Notification) -> Vec<Output> {
        vec![Output::SessionDown(
            SessionDownReason::RemoteNotification(bgp::Message::Notification(err)),
            None,
        )]
    }

    fn on_route_refresh(&mut self, family: Family) -> Vec<Output> {
        if self.state != State::Established {
            let notif = fsm_error(self.state);
            return vec![Output::SessionDown(
                SessionDownReason::LocalNotification(notif.clone()),
                Some(notif),
            )];
        }
        vec![Output::RouteRefresh(family)]
    }

    fn on_keepalive_timer_expired(&mut self) -> Vec<Output> {
        match self.state {
            State::OpenConfirm | State::Established if self.keepalive_interval > 0 => vec![
                Output::SendMessage(bgp::Message::Keepalive),
                Output::SetKeepaliveTimer(self.keepalive_interval),
            ],
            _ => Vec::new(),
        }
    }

    fn on_hold_timer_expired(&mut self) -> Vec<Output> {
        match self.state {
            State::OpenSent | State::OpenConfirm | State::Established => {
                let notif =
                    bgp::Message::Notification(rustybgp_packet::Notification::HoldTimerExpired);
                vec![Output::SessionDown(
                    SessionDownReason::HoldTimerExpired,
                    Some(notif),
                )]
            }
            _ => Vec::new(),
        }
    }

    fn on_update_sent(&mut self) -> Vec<Output> {
        if self.state == State::Established && self.keepalive_interval > 0 {
            vec![Output::SetKeepaliveTimer(self.keepalive_interval)]
        } else {
            Vec::new()
        }
    }

    fn on_disconnected(&mut self) -> Vec<Output> {
        vec![Output::SessionDown(SessionDownReason::IoError, None)]
    }

    fn on_admin_shutdown(&mut self) -> Vec<Output> {
        vec![Output::SessionDown(
            SessionDownReason::AdminShutdown,
            Some(bgp::Message::Notification(
                rustybgp_packet::Notification::CeaseAdminShutdown,
            )),
        )]
    }
}

/// Connection role for collision detection (RFC 4271 §6.8).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Role {
    Active,
    Passive,
}

impl Role {
    fn other(self) -> Self {
        match self {
            Role::Active => Role::Passive,
            Role::Passive => Role::Active,
        }
    }
}

/// Output from PeerFsm, wrapping Connection outputs with role information
/// and collision detection results.
pub(crate) enum PeerFsmOutput {
    /// An output from the Connection for the given role.
    Connection(Role, Output),
    /// The driver should close this session; the FSM rejected the connection.
    CloseConnection,
    /// Passive connection reached OpenConfirm; Driver should stop active
    /// connection attempts (no new TCP connect while passive is progressing).
    StopActiveConnect,
}

/// Manages up to two concurrent Sessions (active + passive) for a single
/// BGP peer. Handles collision detection per RFC 4271 §6.8.
///
/// Pure logic — no async, no I/O.
pub(crate) struct PeerFsm {
    active: Option<Connection>,
    passive: Option<Connection>,
    pub(crate) local_router_id: u32,
    local_asn: u32,
    local_cap: Vec<Capability>,
    local_holdtime: u64,
    expected_remote_asn: u32,
    /// Configured Add-Path send-max per family, copied from PeerParams at
    /// construction.  PeerFsm cannot access PeerConfig/PeerParams directly
    /// (they are event.rs-layer types), so the value is passed in and kept
    /// here as a template.  It is cloned into each new Connection on TCP
    /// connect; Connection::send_max is then trimmed to negotiated families
    /// during on_open().
    send_max: FnvHashMap<Family, usize>,
}

impl PeerFsm {
    pub(crate) fn new(
        local_router_id: u32,
        local_asn: u32,
        local_cap: Vec<Capability>,
        local_holdtime: u64,
        expected_remote_asn: u32,
        send_max: FnvHashMap<Family, usize>,
    ) -> Self {
        PeerFsm {
            active: None,
            passive: None,
            local_router_id,
            local_asn,
            local_cap,
            local_holdtime,
            expected_remote_asn,
            send_max,
        }
    }

    /// Close a connection, removing it from its slot.
    fn close_connection(&mut self, role: Role) {
        match role {
            Role::Active => self.active = None,
            Role::Passive => self.passive = None,
        }
    }

    /// Reference to the Connection for the given role.
    pub(crate) fn connection(&self, role: Role) -> Option<&Connection> {
        match role {
            Role::Active => self.active.as_ref(),
            Role::Passive => self.passive.as_ref(),
        }
    }

    /// Current FSM state for the given role, or Idle if no connection exists.
    pub(crate) fn state(&self, role: Role) -> State {
        self.connection(role)
            .map(|s| s.state())
            .unwrap_or(State::Idle)
    }

    /// Mutable reference to the Connection for the given role.
    fn connection_mut(&mut self, role: Role) -> Option<&mut Connection> {
        match role {
            Role::Active => self.active.as_mut(),
            Role::Passive => self.passive.as_mut(),
        }
    }

    /// Process an input for the given role's Connection.
    /// For Input::Connected, creates the Connection if the slot is free or returns
    /// CloseConnection if a Connection for this role already exists.
    /// Includes collision detection: if both Connections reach OpenConfirm,
    /// the loser is sent a CEASE notification and closed.
    pub(crate) fn process(&mut self, role: Role, input: Input) -> Vec<PeerFsmOutput> {
        if let Input::Connected(is_restarting) = input {
            return self.on_connected(role, is_restarting);
        }
        let Some(session) = self.connection_mut(role) else {
            return Vec::new();
        };
        let outputs = session.process(input);

        let entered_open_confirm = outputs
            .iter()
            .any(|o| matches!(o, Output::StateChanged(State::OpenConfirm)));
        let session_down = outputs.iter().any(|o| matches!(o, Output::SessionDown(..)));

        let send_max = &self.send_max;
        let local_cap = &self.local_cap;
        let mut result: Vec<PeerFsmOutput> = outputs
            .into_iter()
            .map(|o| {
                if let Output::SessionEstablished {
                    remote_asn,
                    remote_id,
                    remote_holdtime,
                    remote_capabilities,
                    effective_max: _,
                } = o
                {
                    let effective_max: FnvHashMap<Family, usize> = send_max
                        .iter()
                        .filter(|(family, _)| {
                            let local_tx = local_cap.iter().any(|c| {
                                if let Capability::AddPath(entries) = c {
                                    entries.iter().any(|(f, m)| f == *family && m & 0x2 != 0)
                                } else {
                                    false
                                }
                            });
                            let remote_rx = remote_capabilities.iter().any(|c| {
                                if let Capability::AddPath(entries) = c {
                                    entries.iter().any(|(f, m)| f == *family && m & 0x1 != 0)
                                } else {
                                    false
                                }
                            });
                            local_tx && remote_rx
                        })
                        .map(|(f, v)| (*f, *v))
                        .collect();
                    PeerFsmOutput::Connection(
                        role,
                        Output::SessionEstablished {
                            remote_asn,
                            remote_id,
                            remote_holdtime,
                            remote_capabilities,
                            effective_max,
                        },
                    )
                } else {
                    PeerFsmOutput::Connection(role, o)
                }
            })
            .collect();

        if entered_open_confirm {
            if role == Role::Passive {
                result.push(PeerFsmOutput::StopActiveConnect);
            }
            if let Some(loser) = self.check_collision(role) {
                let cease = bgp::Message::Notification(
                    rustybgp_packet::Notification::CeaseConnectionCollision,
                );
                if loser == role {
                    // Calling task's own connection lost: emit SessionDown so the
                    // driver terminates this task and sends the CEASE notification.
                    result.push(PeerFsmOutput::Connection(
                        role,
                        Output::SessionDown(
                            SessionDownReason::LocalNotification(cease.clone()),
                            Some(cease),
                        ),
                    ));
                } else {
                    // Other connection lost: ConnArbiter intercepts via out_role != role
                    // and delivers the CEASE to the losing connection's close channel.
                    result.push(PeerFsmOutput::Connection(loser, Output::SendMessage(cease)));
                }
            }
        }

        // Auto-clear the session slot and emit StateChanged(Idle) when the
        // session goes down, so the driver always sees a paired SessionDown +
        // StateChanged(Idle) without needing special-case knowledge here.
        if session_down {
            self.close_connection(role);
            result.push(PeerFsmOutput::Connection(
                role,
                Output::StateChanged(State::Idle),
            ));
        }

        result
    }

    /// Handle a new TCP connection for the given role.
    /// Creates a Connection and starts the OPEN exchange, or returns CloseConnection
    /// if a Connection for this role already exists.
    fn on_connected(&mut self, role: Role, is_restarting: bool) -> Vec<PeerFsmOutput> {
        let slot = match role {
            Role::Active => &mut self.active,
            Role::Passive => &mut self.passive,
        };
        if slot.is_some() {
            return vec![PeerFsmOutput::CloseConnection];
        }
        // Apply R-bit (0x8) to the GR capability when the local speaker is
        // the restarting speaker.  local_cap stores caps without R-bit so that
        // no mutation is needed when recovery completes.
        let effective_cap = if is_restarting {
            self.local_cap
                .iter()
                .map(|c| {
                    if let Capability::GracefulRestart {
                        flags,
                        restart_time,
                        families,
                    } = c
                    {
                        Capability::GracefulRestart {
                            flags: flags | 0x8,
                            restart_time: *restart_time,
                            families: families.clone(),
                        }
                    } else {
                        c.clone()
                    }
                })
                .collect()
        } else {
            self.local_cap.clone()
        };
        *slot = Some(Connection::new(
            self.local_asn,
            self.local_router_id,
            effective_cap,
            self.local_holdtime,
            self.expected_remote_asn,
        ));
        let outputs = slot.as_mut().unwrap().process(Input::Connected(false));
        outputs
            .into_iter()
            .map(|o| PeerFsmOutput::Connection(role, o))
            .collect()
    }

    /// RFC 4271 §6.8: determine which role wins a connection collision.
    /// The Active connection wins when local Router ID > remote Router ID,
    /// the Passive connection wins when it is lower. RFC 6286 §2.3: when the
    /// IDs are equal, the connection initiated by the speaker with the larger
    /// AS number is preserved.
    fn collision_winner(&self, role: Role) -> Role {
        let (remote_id, remote_asn) = self
            .connection(role)
            .map(|s| (s.remote_id(), s.remote_asn))
            .unwrap_or((0, 0));
        let local_wins = match self.local_router_id.cmp(&remote_id) {
            std::cmp::Ordering::Equal => self.local_asn > remote_asn,
            ord => ord == std::cmp::Ordering::Greater,
        };
        if local_wins {
            Role::Active
        } else {
            Role::Passive
        }
    }

    /// Check for collision when a Connection enters OpenConfirm.
    /// Returns the losing Role, or None if no collision exists.
    fn check_collision(&mut self, role: Role) -> Option<Role> {
        let other_role = role.other();
        let other_state = self.connection(other_role)?.state();

        // Collision only if the other connection is also in OpenConfirm or Established
        if other_state != State::OpenConfirm && other_state != State::Established {
            return None;
        }

        // Established always wins over a new OpenConfirm connection (BIRD/FRR behavior).
        // RFC 4271 §6.8 BGP ID comparison applies only when both are in OpenConfirm.
        let loser = if other_state == State::Established {
            role
        } else {
            self.collision_winner(role).other()
        };

        self.close_connection(loser);
        Some(loser)
    }

    pub(crate) fn configured_send_max(&self) -> &FnvHashMap<Family, usize> {
        &self.send_max
    }

    pub(crate) fn local_cap(&self) -> &[Capability] {
        &self.local_cap
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    fn local_router_id() -> u32 {
        u32::from(Ipv4Addr::new(1, 1, 1, 1))
    }

    fn remote_router_id() -> u32 {
        u32::from(Ipv4Addr::new(2, 2, 2, 2))
    }

    fn basic_connection() -> Connection {
        Connection::new(
            65001,
            local_router_id(),
            vec![Capability::MultiProtocol(Family::IPV4)],
            90,
            65002,
        )
    }

    fn remote_open(asn: u32, router_id: u32, holdtime: u16) -> bgp::Message {
        bgp::Message::Open(bgp::Open {
            as_number: asn,
            holdtime: HoldTime::new(holdtime).unwrap(),
            router_id,
            capability: vec![
                Capability::MultiProtocol(Family::IPV4),
                Capability::FourOctetAsNumber(asn),
            ],
        })
    }

    fn has_output<F: Fn(&Output) -> bool>(outputs: &[Output], pred: F) -> bool {
        outputs.iter().any(pred)
    }

    #[test]
    fn connected_sends_open_and_transitions_to_open_sent() {
        let mut s = basic_connection();
        assert_eq!(s.state(), State::Idle);

        let out = s.process(Input::Connected(false));
        assert_eq!(s.state(), State::OpenSent);
        assert!(has_output(&out, |o| matches!(
            o,
            Output::SendMessage(bgp::Message::Open(_))
        )));
        assert!(has_output(&out, |o| matches!(
            o,
            Output::StateChanged(State::OpenSent)
        )));
    }

    #[test]
    fn open_exchange_reaches_established() {
        let mut s = basic_connection();
        let _ = s.process(Input::Connected(false));
        assert_eq!(s.state(), State::OpenSent);

        // Receive remote OPEN
        let out = s.process(Input::MessageReceived(remote_open(
            65002,
            remote_router_id(),
            60,
        )));
        assert_eq!(s.state(), State::OpenConfirm);
        assert!(has_output(&out, |o| matches!(
            o,
            Output::SendMessage(bgp::Message::Keepalive)
        )));
        assert!(has_output(&out, |o| matches!(
            o,
            Output::SessionNegotiated(_)
        )));
        assert!(has_output(&out, |o| matches!(
            o,
            Output::SetKeepaliveTimer(20)
        ))); // min(90,60)/3
        assert!(has_output(&out, |o| matches!(o, Output::SetHoldTimer(60)))); // min(90,60)
        assert!(has_output(&out, |o| matches!(
            o,
            Output::StateChanged(State::OpenConfirm)
        )));

        // Receive KEEPALIVE -> Established
        let out = s.process(Input::MessageReceived(bgp::Message::Keepalive));
        assert_eq!(s.state(), State::Established);
        assert!(has_output(&out, |o| matches!(
            o,
            Output::SessionEstablished { .. }
        )));
        assert!(has_output(&out, |o| matches!(
            o,
            Output::StateChanged(State::Established)
        )));
    }

    #[test]
    fn open_without_four_octet_as_number_still_establishes_with_two_byte_as() {
        let mut s = basic_connection();
        let _ = s.process(Input::Connected(false));
        assert_eq!(s.state(), State::OpenSent);

        // Remote OPEN without the Four-Octet AS Number capability (RFC 6793
        // OLD BGP speaker): the session must still establish, falling back
        // to two-octet AS_PATH/AGGREGATOR encoding instead of refusing.
        let open = bgp::Message::Open(bgp::Open {
            as_number: 65002,
            holdtime: HoldTime::new(60).unwrap(),
            router_id: remote_router_id(),
            capability: vec![Capability::MultiProtocol(Family::IPV4)],
        });
        let out = s.process(Input::MessageReceived(open));

        assert_eq!(s.state(), State::OpenConfirm);
        assert!(!has_output(&out, |o| matches!(o, Output::SessionDown(..))));
        let codec = out.iter().find_map(|o| match o {
            Output::SessionNegotiated(codec) => Some(codec),
            _ => None,
        });
        assert!(
            codec.is_some_and(|c| c.two_byte_as),
            "expected SessionNegotiated with two_byte_as == true"
        );

        // The session proceeds normally: KEEPALIVE -> Established.
        let out = s.process(Input::MessageReceived(bgp::Message::Keepalive));
        assert_eq!(s.state(), State::Established);
        assert!(has_output(&out, |o| matches!(
            o,
            Output::SessionEstablished { .. }
        )));
    }

    #[test]
    fn session_established_carries_remote_peer_info() {
        let mut s = basic_connection();
        let _ = s.process(Input::Connected(false));
        let _ = s.process(Input::MessageReceived(remote_open(
            65002,
            remote_router_id(),
            60,
        )));
        let out = s.process(Input::MessageReceived(bgp::Message::Keepalive));
        let established = out.iter().find_map(|o| {
            if let Output::SessionEstablished {
                remote_asn,
                remote_id,
                remote_holdtime,
                ..
            } = o
            {
                Some((*remote_asn, *remote_id, *remote_holdtime))
            } else {
                None
            }
        });
        assert_eq!(established, Some((65002, remote_router_id(), 60)));
    }

    #[test]
    fn session_down_does_not_include_state_changed() {
        let mut s = basic_connection();
        let _ = s.process(Input::Connected(false));
        let _ = s.process(Input::MessageReceived(remote_open(
            65002,
            remote_router_id(),
            60,
        )));
        let _ = s.process(Input::MessageReceived(bgp::Message::Keepalive));
        assert_eq!(s.state(), State::Established);

        let out = s.process(Input::HoldTimerExpired);
        assert!(has_output(&out, |o| matches!(
            o,
            Output::SessionDown(SessionDownReason::HoldTimerExpired, _)
        )));
        assert!(!has_output(&out, |o| matches!(o, Output::StateChanged(_))));
    }

    #[test]
    fn admin_shutdown_sends_notification_and_session_down() {
        let mut s = basic_connection();
        let _ = s.process(Input::Connected(false));
        let _ = s.process(Input::MessageReceived(remote_open(
            65002,
            remote_router_id(),
            60,
        )));
        let _ = s.process(Input::MessageReceived(bgp::Message::Keepalive));
        assert_eq!(s.state(), State::Established);

        let out = s.process(Input::AdminShutdown);
        assert!(has_output(&out, |o| matches!(
            o,
            Output::SessionDown(SessionDownReason::AdminShutdown, Some(_))
        )));
        assert!(!has_output(&out, |o| matches!(o, Output::StateChanged(_))));
    }

    #[test]
    fn disconnected_produces_session_down_io_error() {
        let mut s = basic_connection();
        let _ = s.process(Input::Connected(false));
        let _ = s.process(Input::MessageReceived(remote_open(
            65002,
            remote_router_id(),
            60,
        )));
        let _ = s.process(Input::MessageReceived(bgp::Message::Keepalive));
        assert_eq!(s.state(), State::Established);

        let out = s.process(Input::Disconnected);
        assert!(has_output(&out, |o| matches!(
            o,
            Output::SessionDown(SessionDownReason::IoError, _)
        )));
        assert!(!has_output(&out, |o| matches!(o, Output::StateChanged(_))));
    }

    #[test]
    fn asn_mismatch_sends_notification() {
        let mut s = basic_connection();
        let _ = s.process(Input::Connected(false));

        let out = s.process(Input::MessageReceived(remote_open(
            65099,
            remote_router_id(),
            60,
        )));
        assert!(has_output(&out, |o| matches!(
            o,
            Output::SessionDown(SessionDownReason::LocalNotification(_), Some(_))
        )));
    }

    fn ibgp_connection() -> Connection {
        Connection::new(
            65001,
            local_router_id(),
            vec![Capability::MultiProtocol(Family::IPV4)],
            90,
            65001,
        )
    }

    fn is_bad_bgp_identifier(o: &Output) -> bool {
        matches!(
            o,
            Output::SessionDown(
                SessionDownReason::LocalNotification(_),
                Some(bgp::Message::Notification(
                    rustybgp_packet::Notification::OpenBadBgpIdentifier
                ))
            )
        )
    }

    #[test]
    fn ibgp_same_router_id_sends_bad_bgp_identifier() {
        let mut s = ibgp_connection();
        let _ = s.process(Input::Connected(false));
        let out = s.process(Input::MessageReceived(remote_open(
            65001,
            local_router_id(),
            60,
        )));
        assert!(has_output(&out, is_bad_bgp_identifier));
        assert_ne!(s.state(), State::OpenConfirm);
    }

    #[test]
    fn ibgp_different_router_id_accepted() {
        let mut s = ibgp_connection();
        let _ = s.process(Input::Connected(false));
        let out = s.process(Input::MessageReceived(remote_open(
            65001,
            remote_router_id(),
            60,
        )));
        assert_eq!(s.state(), State::OpenConfirm);
        assert!(!has_output(&out, |o| matches!(o, Output::SessionDown(..))));
    }

    #[test]
    fn ebgp_same_router_id_accepted() {
        // RFC 6286 2.2 applies the check to internal peers only.
        let mut s = basic_connection();
        let _ = s.process(Input::Connected(false));
        let out = s.process(Input::MessageReceived(remote_open(
            65002,
            local_router_id(),
            60,
        )));
        assert_eq!(s.state(), State::OpenConfirm);
        assert!(!has_output(&out, |o| matches!(o, Output::SessionDown(..))));
    }

    #[test]
    fn open_in_unexpected_state_sends_fsm_error() {
        let mut s = basic_connection();
        let _ = s.process(Input::Connected(false));
        let _ = s.process(Input::MessageReceived(remote_open(
            65002,
            remote_router_id(),
            60,
        )));
        let _ = s.process(Input::MessageReceived(bgp::Message::Keepalive));
        assert_eq!(s.state(), State::Established);

        // OPEN received in Established → FSM error
        let out = s.process(Input::MessageReceived(remote_open(
            65002,
            remote_router_id(),
            60,
        )));
        assert!(has_output(&out, |o| matches!(
            o,
            Output::SessionDown(SessionDownReason::LocalNotification(_), Some(_))
        )));
    }

    #[test]
    fn dynamic_peer_accepts_any_asn() {
        let mut s = Connection::new(
            65001,
            local_router_id(),
            vec![Capability::MultiProtocol(Family::IPV4)],
            90,
            0, // accept any
        );
        let _ = s.process(Input::Connected(false));

        let out = s.process(Input::MessageReceived(remote_open(
            65099,
            remote_router_id(),
            60,
        )));
        assert_eq!(s.state(), State::OpenConfirm);
        assert!(!has_output(&out, |o| matches!(o, Output::SessionDown(..))));
    }

    #[test]
    fn holdtime_negotiation_uses_minimum() {
        let mut s = basic_connection(); // local_holdtime = 90
        let _ = s.process(Input::Connected(false));

        let _ = s.process(Input::MessageReceived(remote_open(
            65002,
            remote_router_id(),
            30,
        )));
        assert_eq!(s.negotiated_holdtime(), 30);
    }

    #[test]
    fn holdtimer_expiry_shuts_down() {
        let mut s = basic_connection();
        let _ = s.process(Input::Connected(false));
        let _ = s.process(Input::MessageReceived(remote_open(
            65002,
            remote_router_id(),
            60,
        )));
        let _ = s.process(Input::MessageReceived(bgp::Message::Keepalive));
        assert_eq!(s.state(), State::Established);

        let out = s.process(Input::HoldTimerExpired);
        assert!(has_output(&out, |o| matches!(
            o,
            Output::SessionDown(SessionDownReason::HoldTimerExpired, _)
        )));
    }

    #[test]
    fn connected_starts_initial_hold_timer() {
        let mut s = basic_connection();
        let out = s.process(Input::Connected(false));
        assert!(has_output(&out, |o| matches!(
            o,
            Output::SetHoldTimer(INITIAL_HOLD_SECS)
        )));
    }

    #[test]
    fn hold_timer_expired_in_open_sent_shuts_down() {
        let mut s = basic_connection();
        let _ = s.process(Input::Connected(false));
        let out = s.process(Input::HoldTimerExpired);
        assert!(has_output(&out, |o| matches!(
            o,
            Output::SessionDown(SessionDownReason::HoldTimerExpired, _)
        )));
    }

    #[test]
    fn keepalive_timer_expired_sends_keepalive_and_rearms() {
        let mut s = basic_connection();
        let _ = s.process(Input::Connected(false));
        let _ = s.process(Input::MessageReceived(remote_open(
            65002,
            remote_router_id(),
            60,
        )));
        assert_eq!(s.state(), State::OpenConfirm);

        // RFC 4271 §8.2.2: keepalive timer fires in OpenConfirm → send KEEPALIVE + re-arm
        let out = s.process(Input::KeepaliveTimerExpired);
        assert!(has_output(&out, |o| matches!(
            o,
            Output::SendMessage(bgp::Message::Keepalive)
        )));
        assert!(has_output(&out, |o| matches!(
            o,
            Output::SetKeepaliveTimer(20)
        )));
    }

    #[test]
    fn keepalive_timer_expired_in_established_sends_keepalive_and_rearms() {
        let mut s = basic_connection();
        let _ = s.process(Input::Connected(false));
        let _ = s.process(Input::MessageReceived(remote_open(
            65002,
            remote_router_id(),
            60,
        )));
        let _ = s.process(Input::MessageReceived(bgp::Message::Keepalive));
        assert_eq!(s.state(), State::Established);

        // RFC 4271 §8.2.2: keepalive timer fires in Established → send KEEPALIVE + re-arm
        let out = s.process(Input::KeepaliveTimerExpired);
        assert!(has_output(&out, |o| matches!(
            o,
            Output::SendMessage(bgp::Message::Keepalive)
        )));
        assert!(has_output(&out, |o| matches!(
            o,
            Output::SetKeepaliveTimer(20)
        )));
        assert!(!has_output(&out, |o| matches!(o, Output::SessionDown(..))));
    }

    #[test]
    fn keepalive_timer_expired_in_idle_is_noop() {
        let mut s = basic_connection();
        assert_eq!(s.state(), State::Idle);

        // Timer fires before session is active → silently ignored
        let out = s.process(Input::KeepaliveTimerExpired);
        assert!(out.is_empty());
    }

    #[test]
    fn keepalive_in_established_resets_hold_timer() {
        let mut s = basic_connection();
        let _ = s.process(Input::Connected(false));
        let _ = s.process(Input::MessageReceived(remote_open(
            65002,
            remote_router_id(),
            60,
        )));
        let _ = s.process(Input::MessageReceived(bgp::Message::Keepalive));
        assert_eq!(s.state(), State::Established);

        // KEEPALIVE received → reset hold timer to full negotiated_holdtime
        let out = s.process(Input::MessageReceived(bgp::Message::Keepalive));
        assert!(has_output(&out, |o| matches!(o, Output::SetHoldTimer(60))));
        assert!(!has_output(&out, |o| matches!(o, Output::SessionDown(..))));
    }

    #[test]
    fn update_in_established_resets_hold_timer() {
        let mut s = basic_connection();
        let _ = s.process(Input::Connected(false));
        let _ = s.process(Input::MessageReceived(remote_open(
            65002,
            remote_router_id(),
            60,
        )));
        let _ = s.process(Input::MessageReceived(bgp::Message::Keepalive));
        assert_eq!(s.state(), State::Established);

        // UPDATE received → reset hold timer to full negotiated_holdtime
        let update = bgp::Message::eor(rustybgp_packet::Family::IPV4);
        let out = s.process(Input::MessageReceived(update));
        assert!(has_output(&out, |o| matches!(o, Output::SetHoldTimer(60))));
        assert!(!has_output(&out, |o| matches!(o, Output::SessionDown(..))));
    }

    #[test]
    fn hold_timer_expired_in_idle_is_noop() {
        let mut s = basic_connection();
        assert_eq!(s.state(), State::Idle);

        // Timer fires before session is active → silently ignored
        let out = s.process(Input::HoldTimerExpired);
        assert!(out.is_empty());
    }

    #[test]
    fn keepalive_in_unexpected_state_sends_fsm_error() {
        let mut s = basic_connection();
        let _ = s.process(Input::Connected(false));
        // State is now OpenSent — KEEPALIVE before OPEN is an FSM error
        let out = s.process(Input::MessageReceived(bgp::Message::Keepalive));
        assert!(has_output(&out, |o| matches!(
            o,
            Output::SessionDown(SessionDownReason::LocalNotification(_), Some(_))
        )));
    }

    #[test]
    fn route_refresh_in_established_triggers_readvertise() {
        let mut s = basic_connection();
        let _ = s.process(Input::Connected(false));
        let _ = s.process(Input::MessageReceived(remote_open(
            65002,
            remote_router_id(),
            60,
        )));
        let _ = s.process(Input::MessageReceived(bgp::Message::Keepalive));
        assert_eq!(s.state(), State::Established);

        let out = s.process(Input::MessageReceived(bgp::Message::RouteRefresh {
            family: Family::IPV4,
        }));
        assert!(has_output(&out, |o| matches!(
            o,
            Output::RouteRefresh(Family::IPV4)
        )));
        assert!(!has_output(&out, |o| matches!(o, Output::SessionDown(..))));
    }

    /// RFC 6608 subcode carried by the FSM-error NOTIFICATION in `out`.
    fn fsm_error_subcode(out: &[Output]) -> Option<u8> {
        out.iter().find_map(|o| match o {
            Output::SessionDown(
                _,
                Some(bgp::Message::Notification(
                    rustybgp_packet::Notification::FsmUnexpectedState { subcode },
                )),
            ) => Some(*subcode),
            _ => None,
        })
    }

    #[test]
    fn fsm_error_uses_rfc6608_subcodes() {
        // OpenSent: KEEPALIVE before OPEN → subcode 1.
        let mut s = basic_connection();
        let _ = s.process(Input::Connected(false));
        let out = s.process(Input::MessageReceived(bgp::Message::Keepalive));
        assert_eq!(fsm_error_subcode(&out), Some(1));

        // OpenConfirm: ROUTE-REFRESH → subcode 2.
        let mut s = basic_connection();
        let _ = s.process(Input::Connected(false));
        let _ = s.process(Input::MessageReceived(remote_open(
            65002,
            remote_router_id(),
            60,
        )));
        assert_eq!(s.state(), State::OpenConfirm);
        let out = s.process(Input::MessageReceived(bgp::Message::RouteRefresh {
            family: Family::IPV4,
        }));
        assert_eq!(fsm_error_subcode(&out), Some(2));

        // Established: OPEN → subcode 3.
        let mut s = basic_connection();
        let _ = s.process(Input::Connected(false));
        let _ = s.process(Input::MessageReceived(remote_open(
            65002,
            remote_router_id(),
            60,
        )));
        let _ = s.process(Input::MessageReceived(bgp::Message::Keepalive));
        assert_eq!(s.state(), State::Established);
        let out = s.process(Input::MessageReceived(remote_open(
            65002,
            remote_router_id(),
            60,
        )));
        assert_eq!(fsm_error_subcode(&out), Some(3));

        // States without an RFC 6608 subcode report 0 (unspecified).
        let mut s = basic_connection();
        let out = s.process(Input::MessageReceived(bgp::Message::Keepalive));
        assert_eq!(fsm_error_subcode(&out), Some(0));
    }

    #[test]
    fn route_refresh_in_non_established_sends_fsm_error() {
        let mut s = basic_connection();
        let _ = s.process(Input::Connected(false));
        // State is OpenSent
        let out = s.process(Input::MessageReceived(bgp::Message::RouteRefresh {
            family: Family::IPV4,
        }));
        assert!(has_output(&out, |o| matches!(
            o,
            Output::SessionDown(SessionDownReason::LocalNotification(_), Some(_))
        )));
    }

    #[test]
    fn notification_received_shuts_down() {
        let mut s = basic_connection();
        let _ = s.process(Input::Connected(false));

        let notif =
            bgp::Message::Notification(rustybgp_packet::Notification::CeaseAdministrativeReset);
        let out = s.process(Input::MessageReceived(notif));
        assert!(has_output(&out, |o| matches!(
            o,
            Output::SessionDown(SessionDownReason::RemoteNotification(_), _)
        )));
    }

    #[test]
    fn update_in_non_established_shuts_down() {
        let mut s = basic_connection();
        let _ = s.process(Input::Connected(false));
        assert_eq!(s.state(), State::OpenSent);

        let update = bgp::Message::eor(rustybgp_packet::Family::IPV4);
        let out = s.process(Input::MessageReceived(update));
        assert!(has_output(&out, |o| matches!(o, Output::SessionDown(..))));
    }

    #[test]
    fn update_sent_in_established_resets_keepalive_timer() {
        let mut s = basic_connection();
        let _ = s.process(Input::Connected(false));
        let _ = s.process(Input::MessageReceived(remote_open(
            65002,
            remote_router_id(),
            60,
        )));
        let _ = s.process(Input::MessageReceived(bgp::Message::Keepalive));
        assert_eq!(s.state(), State::Established);

        let out = s.process(Input::UpdateSent);
        assert!(has_output(&out, |o| matches!(
            o,
            Output::SetKeepaliveTimer(20)
        )));
    }

    #[test]
    fn update_sent_in_non_established_is_noop() {
        let mut s = basic_connection();
        let _ = s.process(Input::Connected(false));
        assert_eq!(s.state(), State::OpenSent);

        let out = s.process(Input::UpdateSent);
        assert!(out.is_empty());
    }

    #[test]
    fn admin_shutdown_sends_cease() {
        let mut s = basic_connection();
        let _ = s.process(Input::Connected(false));

        let out = s.process(Input::AdminShutdown);
        assert!(has_output(&out, |o| matches!(
            o,
            Output::SessionDown(SessionDownReason::AdminShutdown, Some(_))
        )));
    }

    #[test]
    fn zero_holdtime_disables_timers() {
        let mut s = Connection::new(
            65001,
            local_router_id(),
            vec![Capability::MultiProtocol(Family::IPV4)],
            0, // disabled holdtime
            65002,
        );
        let _ = s.process(Input::Connected(false));

        let out = s.process(Input::MessageReceived(remote_open(
            65002,
            remote_router_id(),
            60,
        )));
        assert_eq!(s.negotiated_holdtime(), 0);
        // Both timers are explicitly disarmed (0), never armed with a value.
        assert!(has_output(&out, |o| matches!(
            o,
            Output::SetKeepaliveTimer(0)
        )));
        assert!(has_output(&out, |o| matches!(o, Output::SetHoldTimer(0))));
        assert!(!has_output(&out, |o| matches!(
            o,
            Output::SetKeepaliveTimer(n) | Output::SetHoldTimer(n) if *n != 0
        )));

        // KEEPALIVE → Established: hold timer must not be (re)armed.
        let out = s.process(Input::MessageReceived(bgp::Message::Keepalive));
        assert_eq!(s.state(), State::Established);
        assert!(!has_output(&out, |o| matches!(o, Output::SetHoldTimer(_))));

        // Further KEEPALIVE / UPDATE: still no hold timer.
        let out = s.process(Input::MessageReceived(bgp::Message::Keepalive));
        assert!(!has_output(&out, |o| matches!(o, Output::SetHoldTimer(_))));
        assert!(out.is_empty());

        // A stray keepalive-timer expiry must not send KEEPALIVE (RFC 4271 §4.4).
        let out = s.process(Input::KeepaliveTimerExpired);
        assert!(out.is_empty());
        let out = s.process(Input::UpdateSent);
        assert!(out.is_empty());
    }

    #[test]
    fn zero_remote_holdtime_disables_timers() {
        // Local 90, remote 0 → negotiated 0; the OpenSent hold timer must be
        // cancelled rather than left running.
        let mut s = basic_connection();
        let out = s.process(Input::Connected(false));
        assert!(has_output(&out, |o| matches!(
            o,
            Output::SetHoldTimer(INITIAL_HOLD_SECS)
        )));
        let out = s.process(Input::MessageReceived(remote_open(
            65002,
            remote_router_id(),
            0,
        )));
        assert_eq!(s.negotiated_holdtime(), 0);
        assert!(has_output(&out, |o| matches!(o, Output::SetHoldTimer(0))));
        assert!(has_output(&out, |o| matches!(
            o,
            Output::SetKeepaliveTimer(0)
        )));
    }

    // --- PeerFsm tests ---

    fn make_peer_fsm(local_id: u32, expected_asn: u32) -> PeerFsm {
        PeerFsm::new(
            local_id,
            65001,
            vec![Capability::MultiProtocol(Family::IPV4)],
            90,
            expected_asn,
            FnvHashMap::default(),
        )
    }

    fn connect(peer: &mut PeerFsm, role: Role) -> Vec<PeerFsmOutput> {
        peer.process(role, Input::Connected(false))
    }

    fn remote_open_msg(asn: u32, router_id: u32) -> bgp::Message {
        bgp::Message::Open(bgp::Open {
            as_number: asn,
            holdtime: HoldTime::new(60).unwrap(),
            router_id,
            capability: vec![
                Capability::MultiProtocol(Family::IPV4),
                Capability::FourOctetAsNumber(asn),
            ],
        })
    }

    fn has_peer_output<F: Fn(&PeerFsmOutput) -> bool>(outputs: &[PeerFsmOutput], pred: F) -> bool {
        outputs.iter().any(pred)
    }

    #[test]
    fn peer_fsm_single_active_reaches_established() {
        let mut peer = make_peer_fsm(local_router_id(), 65002);
        connect(&mut peer, Role::Active);

        let out = peer.process(
            Role::Active,
            Input::MessageReceived(remote_open_msg(65002, remote_router_id())),
        );
        assert_eq!(
            peer.connection(Role::Active).unwrap().state(),
            State::OpenConfirm
        );
        assert!(!has_peer_output(&out, |o| matches!(
            o,
            PeerFsmOutput::CloseConnection
        )));

        let out = peer.process(
            Role::Active,
            Input::MessageReceived(bgp::Message::Keepalive),
        );
        assert_eq!(
            peer.connection(Role::Active).unwrap().state(),
            State::Established
        );
        assert!(!has_peer_output(&out, |o| matches!(
            o,
            PeerFsmOutput::CloseConnection
        )));
    }

    #[test]
    fn peer_fsm_single_passive_reaches_established() {
        let mut peer = make_peer_fsm(local_router_id(), 65002);
        connect(&mut peer, Role::Passive);

        peer.process(
            Role::Passive,
            Input::MessageReceived(remote_open_msg(65002, remote_router_id())),
        );
        peer.process(
            Role::Passive,
            Input::MessageReceived(bgp::Message::Keepalive),
        );
        assert_eq!(
            peer.connection(Role::Passive).unwrap().state(),
            State::Established
        );
    }

    #[test]
    fn peer_fsm_passive_open_confirm_emits_stop_active_connect() {
        let mut peer = make_peer_fsm(local_router_id(), 65002);
        connect(&mut peer, Role::Passive);

        // Passive receives OPEN → enters OpenConfirm → StopActiveConnect emitted
        let out = peer.process(
            Role::Passive,
            Input::MessageReceived(remote_open_msg(65002, remote_router_id())),
        );
        assert_eq!(
            peer.connection(Role::Passive).unwrap().state(),
            State::OpenConfirm
        );
        assert!(has_peer_output(&out, |o| matches!(
            o,
            PeerFsmOutput::StopActiveConnect
        )));
    }

    #[test]
    fn peer_fsm_active_open_confirm_does_not_emit_stop_active_connect() {
        let mut peer = make_peer_fsm(local_router_id(), 65002);
        connect(&mut peer, Role::Active);

        // Active receives OPEN → enters OpenConfirm → StopActiveConnect NOT emitted
        let out = peer.process(
            Role::Active,
            Input::MessageReceived(remote_open_msg(65002, remote_router_id())),
        );
        assert_eq!(
            peer.connection(Role::Active).unwrap().state(),
            State::OpenConfirm
        );
        assert!(!has_peer_output(&out, |o| matches!(
            o,
            PeerFsmOutput::StopActiveConnect
        )));
    }

    #[test]
    fn peer_fsm_no_collision_when_only_one_in_open_confirm() {
        let high_id = u32::from(Ipv4Addr::new(10, 0, 0, 1));
        let low_id = u32::from(Ipv4Addr::new(1, 0, 0, 1));

        let mut peer = make_peer_fsm(high_id, 65001);
        connect(&mut peer, Role::Active);
        connect(&mut peer, Role::Passive);

        // Active receives OPEN → OpenConfirm, passive still in OpenSent → no collision
        let out = peer.process(
            Role::Active,
            Input::MessageReceived(remote_open_msg(65001, low_id)),
        );
        assert!(!has_peer_output(&out, |o| matches!(
            o,
            PeerFsmOutput::CloseConnection
        )));
        assert!(peer.connection(Role::Active).is_some());
        assert!(peer.connection(Role::Passive).is_some());
    }

    #[test]
    fn peer_fsm_collision_active_wins_when_local_id_higher() {
        let high_id = u32::from(Ipv4Addr::new(10, 0, 0, 1));
        let low_id = u32::from(Ipv4Addr::new(1, 0, 0, 1));

        let mut peer = make_peer_fsm(high_id, 65001);
        connect(&mut peer, Role::Active);
        connect(&mut peer, Role::Passive);

        // Active → OpenConfirm
        peer.process(
            Role::Active,
            Input::MessageReceived(remote_open_msg(65001, low_id)),
        );

        // Passive → OpenConfirm → collision detected
        let out = peer.process(
            Role::Passive,
            Input::MessageReceived(remote_open_msg(65001, low_id)),
        );

        // local_id > remote_id → active wins → passive (caller) gets SessionDown with CEASE
        assert!(has_peer_output(&out, |o| matches!(
            o,
            PeerFsmOutput::Connection(Role::Passive, Output::SessionDown(..))
        )));
        assert!(peer.connection(Role::Active).is_some());
        assert!(peer.connection(Role::Passive).is_none());
    }

    #[test]
    fn peer_fsm_collision_passive_wins_when_local_id_lower() {
        let high_id = u32::from(Ipv4Addr::new(10, 0, 0, 1));
        let low_id = u32::from(Ipv4Addr::new(1, 0, 0, 1));

        let mut peer = make_peer_fsm(low_id, 65001);
        connect(&mut peer, Role::Active);
        connect(&mut peer, Role::Passive);

        // Active → OpenConfirm
        peer.process(
            Role::Active,
            Input::MessageReceived(remote_open_msg(65001, high_id)),
        );

        // Passive → OpenConfirm → collision detected
        let out = peer.process(
            Role::Passive,
            Input::MessageReceived(remote_open_msg(65001, high_id)),
        );

        // local_id < remote_id → passive wins → active gets CEASE and is removed
        assert!(has_peer_output(&out, |o| matches!(
            o,
            PeerFsmOutput::Connection(Role::Active, Output::SendMessage(_))
        )));
        assert!(peer.connection(Role::Active).is_none());
        assert!(peer.connection(Role::Passive).is_some());
    }

    /// Drive both connections to OpenConfirm with the given remote OPEN and
    /// return which role survived the collision.
    fn collide_with(peer: &mut PeerFsm, remote_asn: u32, remote_id: u32) -> Role {
        connect(peer, Role::Active);
        connect(peer, Role::Passive);
        peer.process(
            Role::Active,
            Input::MessageReceived(remote_open_msg(remote_asn, remote_id)),
        );
        peer.process(
            Role::Passive,
            Input::MessageReceived(remote_open_msg(remote_asn, remote_id)),
        );
        match (
            peer.connection(Role::Active).is_some(),
            peer.connection(Role::Passive).is_some(),
        ) {
            (true, false) => Role::Active,
            (false, true) => Role::Passive,
            other => panic!("expected exactly one survivor, got {other:?}"),
        }
    }

    #[test]
    fn peer_fsm_collision_equal_ids_larger_local_as_keeps_active() {
        // RFC 6286 §2.3: equal BGP IDs → keep the connection initiated by
        // the speaker with the larger AS. Local AS 65001 > remote 65000, so
        // our (Active) connection survives.
        let id = local_router_id();
        let mut peer = make_peer_fsm(id, 65000);
        assert_eq!(collide_with(&mut peer, 65000, id), Role::Active);
    }

    #[test]
    fn peer_fsm_collision_equal_ids_larger_remote_as_keeps_passive() {
        // Remote AS 65002 > local 65001: the remote-initiated (Passive)
        // connection survives.
        let id = local_router_id();
        let mut peer = make_peer_fsm(id, 65002);
        assert_eq!(collide_with(&mut peer, 65002, id), Role::Passive);
    }

    #[test]
    fn peer_fsm_collision_router_id_still_decides_when_different() {
        // The AS tie-break must not override a BGP ID difference.
        let high_id = u32::from(Ipv4Addr::new(10, 0, 0, 1));
        let low_id = u32::from(Ipv4Addr::new(1, 0, 0, 1));
        let mut peer = make_peer_fsm(low_id, 65000);
        assert_eq!(collide_with(&mut peer, 65000, high_id), Role::Passive);
        let mut peer = make_peer_fsm(high_id, 65002);
        assert_eq!(collide_with(&mut peer, 65002, low_id), Role::Active);
    }

    #[test]
    fn peer_fsm_collision_established_wins_regardless_of_router_id() {
        // Case 1: local_id > remote_id (Active would also win by BGP ID comparison)
        {
            let high_id = u32::from(Ipv4Addr::new(10, 0, 0, 1));
            let low_id = u32::from(Ipv4Addr::new(1, 0, 0, 1));

            let mut peer = make_peer_fsm(high_id, 65001);
            connect(&mut peer, Role::Active);

            peer.process(
                Role::Active,
                Input::MessageReceived(remote_open_msg(65001, low_id)),
            );
            peer.process(
                Role::Active,
                Input::MessageReceived(bgp::Message::Keepalive),
            );
            assert_eq!(
                peer.connection(Role::Active).unwrap().state(),
                State::Established
            );

            connect(&mut peer, Role::Passive);
            let out = peer.process(
                Role::Passive,
                Input::MessageReceived(remote_open_msg(65001, low_id)),
            );

            // Established Active wins → Passive (caller) gets SessionDown with CEASE
            assert!(has_peer_output(&out, |o| matches!(
                o,
                PeerFsmOutput::Connection(Role::Passive, Output::SessionDown(..))
            )));
            assert!(peer.connection(Role::Active).is_some());
            assert!(peer.connection(Role::Passive).is_none());
        }

        // Case 2: local_id < remote_id (BGP ID comparison alone would let Passive win,
        // but Established must still win)
        {
            let high_id = u32::from(Ipv4Addr::new(10, 0, 0, 1));
            let low_id = u32::from(Ipv4Addr::new(1, 0, 0, 1));

            let mut peer = make_peer_fsm(low_id, 65001);
            connect(&mut peer, Role::Active);

            peer.process(
                Role::Active,
                Input::MessageReceived(remote_open_msg(65001, high_id)),
            );
            peer.process(
                Role::Active,
                Input::MessageReceived(bgp::Message::Keepalive),
            );
            assert_eq!(
                peer.connection(Role::Active).unwrap().state(),
                State::Established
            );

            connect(&mut peer, Role::Passive);
            let out = peer.process(
                Role::Passive,
                Input::MessageReceived(remote_open_msg(65001, high_id)),
            );

            // Established Active still wins even though local_id < remote_id
            assert!(has_peer_output(&out, |o| matches!(
                o,
                PeerFsmOutput::Connection(Role::Passive, Output::SessionDown(..))
            )));
            assert!(peer.connection(Role::Active).is_some());
            assert!(peer.connection(Role::Passive).is_none());
        }
    }

    #[test]
    fn peer_fsm_winner_continues_after_collision() {
        let high_id = u32::from(Ipv4Addr::new(10, 0, 0, 1));
        let low_id = u32::from(Ipv4Addr::new(1, 0, 0, 1));

        let mut peer = make_peer_fsm(high_id, 65001);
        connect(&mut peer, Role::Active);
        connect(&mut peer, Role::Passive);

        // Both reach OpenConfirm → passive closed
        peer.process(
            Role::Active,
            Input::MessageReceived(remote_open_msg(65001, low_id)),
        );
        peer.process(
            Role::Passive,
            Input::MessageReceived(remote_open_msg(65001, low_id)),
        );
        assert!(peer.connection(Role::Passive).is_none());

        // Active continues to Established
        let out = peer.process(
            Role::Active,
            Input::MessageReceived(bgp::Message::Keepalive),
        );
        assert_eq!(
            peer.connection(Role::Active).unwrap().state(),
            State::Established
        );
        assert!(has_peer_output(&out, |o| matches!(
            o,
            PeerFsmOutput::Connection(Role::Active, Output::SessionEstablished { .. })
        )));
    }

    #[test]
    fn peer_fsm_collision_triggered_when_active_enters_open_confirm_second() {
        // Passive reaches OpenConfirm first; collision is triggered when Active
        // subsequently enters OpenConfirm (the reverse order from the other tests).
        let high_id = u32::from(Ipv4Addr::new(10, 0, 0, 1));
        let low_id = u32::from(Ipv4Addr::new(1, 0, 0, 1));

        let mut peer = make_peer_fsm(high_id, 65001);
        connect(&mut peer, Role::Active);
        connect(&mut peer, Role::Passive);

        // Passive → OpenConfirm first; Active still in OpenSent → no collision yet
        let out = peer.process(
            Role::Passive,
            Input::MessageReceived(remote_open_msg(65001, low_id)),
        );
        assert!(!has_peer_output(&out, |o| matches!(
            o,
            PeerFsmOutput::Connection(Role::Active, Output::SendMessage(_))
        )));
        assert_eq!(
            peer.connection(Role::Passive).unwrap().state(),
            State::OpenConfirm
        );

        // Active → OpenConfirm second → collision detected, local_id > remote_id → active wins
        let out = peer.process(
            Role::Active,
            Input::MessageReceived(remote_open_msg(65001, low_id)),
        );
        assert!(has_peer_output(&out, |o| matches!(
            o,
            PeerFsmOutput::Connection(Role::Passive, Output::SendMessage(_))
        )));
        assert!(peer.connection(Role::Active).is_some());
        assert!(peer.connection(Role::Passive).is_none());
    }

    #[test]
    fn peer_fsm_collision_active_loses_when_active_enters_open_confirm_second() {
        // Active enters OpenConfirm second and loses. The SessionDown must appear in
        // the Active outputs so the caller can terminate without a separate close_tx.
        let high_id = u32::from(Ipv4Addr::new(10, 0, 0, 1));
        let low_id = u32::from(Ipv4Addr::new(1, 0, 0, 1));

        // local_id = low_id < remote_id = high_id → passive wins → active loses
        let mut peer = make_peer_fsm(low_id, 65001);
        connect(&mut peer, Role::Active);
        connect(&mut peer, Role::Passive);

        // Passive → OpenConfirm first; no collision yet
        peer.process(
            Role::Passive,
            Input::MessageReceived(remote_open_msg(65001, high_id)),
        );

        // Active → OpenConfirm second → collision, active loses → SessionDown in Active outputs
        let out = peer.process(
            Role::Active,
            Input::MessageReceived(remote_open_msg(65001, high_id)),
        );
        assert!(has_peer_output(&out, |o| matches!(
            o,
            PeerFsmOutput::Connection(Role::Active, Output::SessionDown(..))
        )));
        assert!(peer.connection(Role::Active).is_none());
        assert!(peer.connection(Role::Passive).is_some());
    }

    #[test]
    fn peer_fsm_collision_passive_loses_when_passive_enters_open_confirm_second() {
        // Passive enters OpenConfirm second and loses (same-role loser case for Passive).
        let high_id = u32::from(Ipv4Addr::new(10, 0, 0, 1));
        let low_id = u32::from(Ipv4Addr::new(1, 0, 0, 1));

        // local_id = high_id > remote_id = low_id → active wins → passive loses
        let mut peer = make_peer_fsm(high_id, 65001);
        connect(&mut peer, Role::Active);
        connect(&mut peer, Role::Passive);

        // Active → OpenConfirm first; no collision yet
        peer.process(
            Role::Active,
            Input::MessageReceived(remote_open_msg(65001, low_id)),
        );

        // Passive → OpenConfirm second → collision, passive loses → SessionDown in Passive outputs
        let out = peer.process(
            Role::Passive,
            Input::MessageReceived(remote_open_msg(65001, low_id)),
        );
        assert!(has_peer_output(&out, |o| matches!(
            o,
            PeerFsmOutput::Connection(Role::Passive, Output::SessionDown(..))
        )));
        assert!(peer.connection(Role::Active).is_some());
        assert!(peer.connection(Role::Passive).is_none());
    }

    #[test]
    fn peer_fsm_duplicate_role_rejected() {
        let mut peer = make_peer_fsm(local_router_id(), 65002);
        let out = connect(&mut peer, Role::Active);
        assert!(!has_peer_output(&out, |o| matches!(
            o,
            PeerFsmOutput::CloseConnection
        )));
        // Second Connected on same role → CloseConnection returned
        let out = connect(&mut peer, Role::Active);
        assert!(has_peer_output(&out, |o| matches!(
            o,
            PeerFsmOutput::CloseConnection
        )));
    }

    #[test]
    fn peer_fsm_cease_notification_sent_to_loser() {
        let high_id = u32::from(Ipv4Addr::new(10, 0, 0, 1));
        let low_id = u32::from(Ipv4Addr::new(1, 0, 0, 1));

        let mut peer = make_peer_fsm(high_id, 65001);
        connect(&mut peer, Role::Active);
        connect(&mut peer, Role::Passive);

        peer.process(
            Role::Active,
            Input::MessageReceived(remote_open_msg(65001, low_id)),
        );
        let out = peer.process(
            Role::Passive,
            Input::MessageReceived(remote_open_msg(65001, low_id)),
        );

        // Passive is the caller and the loser: SessionDown with CEASE in outputs
        assert!(has_peer_output(&out, |o| matches!(
            o,
            PeerFsmOutput::Connection(Role::Passive, Output::SessionDown(..))
        )));
    }

    fn reach_established(peer: &mut PeerFsm, role: Role) {
        connect(peer, role);
        peer.process(
            role,
            Input::MessageReceived(remote_open_msg(65002, remote_router_id())),
        );
        peer.process(role, Input::MessageReceived(bgp::Message::Keepalive));
        assert_eq!(peer.connection(role).unwrap().state(), State::Established);
    }

    // After Input::Disconnected the slot is cleared and reconnect succeeds.
    #[test]
    fn disconnected_clears_slot_and_allows_reconnect() {
        let mut peer = make_peer_fsm(local_router_id(), 65002);
        reach_established(&mut peer, Role::Active);

        let out = peer.process(Role::Active, Input::Disconnected);
        assert!(has_peer_output(&out, |o| matches!(
            o,
            PeerFsmOutput::Connection(
                Role::Active,
                Output::SessionDown(SessionDownReason::IoError, _)
            )
        )));
        assert!(peer.connection(Role::Active).is_none());

        // Reconnect succeeds: OPEN is sent, no CloseConnection.
        let out = peer.process(Role::Active, Input::Connected(false));
        assert!(!has_peer_output(&out, |o| matches!(
            o,
            PeerFsmOutput::CloseConnection
        )));
        assert!(has_peer_output(&out, |o| matches!(
            o,
            PeerFsmOutput::Connection(Role::Active, Output::SendMessage(bgp::Message::Open(_)))
        )));
    }

    // PeerFsm::process() appends StateChanged(Idle) whenever session_down is true,
    // so the driver always sees a paired SessionDown + StateChanged(Idle).
    #[test]
    fn peer_fsm_session_down_emits_state_changed_idle() {
        let mut peer = make_peer_fsm(local_router_id(), 65002);
        reach_established(&mut peer, Role::Active);

        let out = peer.process(Role::Active, Input::Disconnected);
        assert!(has_peer_output(&out, |o| matches!(
            o,
            PeerFsmOutput::Connection(
                Role::Active,
                Output::SessionDown(SessionDownReason::IoError, _)
            )
        )));
        assert!(has_peer_output(&out, |o| matches!(
            o,
            PeerFsmOutput::Connection(Role::Active, Output::StateChanged(State::Idle))
        )));

        // StateChanged(Idle) must come after SessionDown in the output vec.
        let session_down_pos = out.iter().position(|o| {
            matches!(
                o,
                PeerFsmOutput::Connection(
                    Role::Active,
                    Output::SessionDown(SessionDownReason::IoError, _)
                )
            )
        });
        let state_changed_pos = out.iter().position(|o| {
            matches!(
                o,
                PeerFsmOutput::Connection(Role::Active, Output::StateChanged(State::Idle))
            )
        });
        assert!(session_down_pos < state_changed_pos);
    }

    #[test]
    fn peer_fsm_admin_shutdown_emits_state_changed_idle() {
        let mut peer = make_peer_fsm(local_router_id(), 65002);
        reach_established(&mut peer, Role::Active);

        let out = peer.process(Role::Active, Input::AdminShutdown);
        assert!(has_peer_output(&out, |o| matches!(
            o,
            PeerFsmOutput::Connection(
                Role::Active,
                Output::SessionDown(SessionDownReason::AdminShutdown, _)
            )
        )));
        assert!(has_peer_output(&out, |o| matches!(
            o,
            PeerFsmOutput::Connection(Role::Active, Output::StateChanged(State::Idle))
        )));
    }
}
