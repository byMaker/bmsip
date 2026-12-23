//! MODULE_CONTRACT: Sans-I/O SIP User Agent (`UserAgent`), Account Registration FSM (RFC 3261 §10), MWI Event Subscription/Notification FSM (RFC 3842 / RFC 6665), BLF Dialog Event FSM (RFC 4235 / RFC 6665), Out-of-Dialog SIP MESSAGE UAC/UAS (RFC 3428), and Invite Dialog FSM (RFC 3261 §9, §12–15).
//! INVARIANTS: Zero I/O or system clock access; handles 401/407 Digest challenges on REGISTER/SUBSCRIBE/INVITE/BYE/UPDATE/REFER/INFO/MESSAGE; enforces RFC 3261 §9.1 CANCEL ordering (defer CANCEL until 1xx arrives); enforces RFC 3428 §8 UDP 1300-byte wire limit and per-target congestion queueing; supports Early Media (`183`/`180` SDP), Hold/Resume, UPDATE (RFC 3311), PRACK/100rel (RFC 3262), Session-Timers (RFC 4028), REFER/Replaces transfer (RFC 3515/3891), Voicemail MWI (RFC 3842/6665), BLF Dialog Subscriptions & Pickup (RFC 4235/5359), INFO DTMF (RFC 2976), Reason (RFC 3326), and P-Asserted-Identity/Privacy (RFC 3323/3325).
//! RFC_REFS: RFC 2976; RFC 3261 Sections 9, 10, 12, 13, 14, 15; RFC 3262; RFC 3264; RFC 3311; RFC 3323; RFC 3325; RFC 3326; RFC 3389; RFC 3428; RFC 3515; RFC 3842; RFC 3891; RFC 4028; RFC 4235; RFC 5359 Section 2.16; RFC 6337; RFC 6665.

use std::collections::{HashMap, VecDeque};
use std::time::{Duration, Instant};

use crate::auth::hash::zeroize_bytes;
use crate::auth::{DigestAlgorithm, DigestChallenge, DigestCredentials};
use crate::error::SipError;
use crate::sdp::{
    negotiate_offer_answer_with_srtp, resolve_outbound_answer_srtp, Direction, NegotiatedSrtp,
    RtpCodec, SdesCryptoAttr, SdpMediaProfile, SdpSession, SrtpMode, SrtpSuite,
};
use crate::sip::{
    BlfDialogEntry, BlfDialogState, BlfStatus, CSeq, CallerIdentity, DialogInfoDocument,
    DialogInfoState, MessageSummary, Method, NameAddr, PidfDocument, PresenceActivity,
    PresenceBasicState, RAck, ReasonHeader, ReplacesHeader, SessionExpires, SessionRefresher,
    SipMessage, SipRequest, SipResponse, SipScheme, SipTransport, SipUri, Via, BLF_CONTENT_TYPE,
    BLF_EVENT_PACKAGE, MAX_DIALOG_ENTRIES, MWI_CONTENT_TYPE, MWI_EVENT_PACKAGE, PIDF_CONTENT_TYPE,
    PRESENCE_ACCEPT_HEADER, PRESENCE_EVENT_PACKAGE, XPIDF_CONTENT_TYPE,
};
use crate::transaction::{RfcTimers, TransactionEvent, TransactionId, TransactionManager};

pub const DEFAULT_USER_AGENT: &str = concat!("bmsip/", env!("CARGO_PKG_VERSION"));
const ALLOW_METHODS_BASE: &str =
    "INVITE, ACK, CANCEL, BYE, OPTIONS, UPDATE, PRACK, INFO, REFER, NOTIFY, SUBSCRIBE";
const ALLOW_METHODS_WITH_MESSAGE: &str =
    "INVITE, ACK, CANCEL, BYE, OPTIONS, UPDATE, PRACK, INFO, REFER, NOTIFY, SUBSCRIBE, MESSAGE";
const ALLOW_EVENTS: &str = "message-summary, dialog, presence, refer";
const SUPPORTED_EXTENSIONS: &str = "timer, 100rel, replaces";
/// Maximum total wire size (headers + body) for an outbound UDP `MESSAGE` per RFC 3428 Section 8.
pub const MAX_UDP_MESSAGE_WIRE_BYTES: usize = 1300;
/// Maximum UTF-8 body size permitted for reliable (`TCP`/`TLS`) `MESSAGE` requests.
pub const MAX_RELIABLE_MESSAGE_BODY_BYTES: usize = 8192;
/// Maximum number of queued out-of-dialog UDP `MESSAGE` requests awaiting an active transaction per target.
pub const MAX_QUEUED_UDP_MESSAGES_PER_TARGET: usize = 16;
/// Default `Content-Type` header used for RFC 3428 SIP `MESSAGE` payloads.
pub const DEFAULT_MESSAGE_CONTENT_TYPE: &str = "text/plain; charset=UTF-8";
const MWI_AUTO_SUBSCRIBE_DELAY: Duration = Duration::from_millis(1500);
const DEFAULT_MWI_EXPIRES_SECS: u32 = 3600;
const MIN_MWI_EXPIRES_SECS: u32 = 60;
/// Maximum simultaneous RFC 4235 BLF peer subscriptions maintained per [`UserAgent`].
pub const MAX_BLF_TARGETS: usize = 64;
const DEFAULT_BLF_EXPIRES_SECS: u32 = 600;
const MIN_BLF_EXPIRES_SECS: u32 = 60;

fn blf_backoff_delay(step: u8) -> Duration {
    match step {
        0 => Duration::from_secs(60),
        1 => Duration::from_secs(120),
        2 => Duration::from_secs(300),
        _ => Duration::from_secs(900),
    }
}
const MAX_STALE_AUTH_RETRIES: u8 = 3;
const MAX_SESSION_TIMER_RETRIES: u8 = 3;
const MAX_GLARE_RETRIES: u8 = 3;

/// RFC 3842 / RFC 6665 Message Waiting Indication (Voicemail) operating mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum MwiMode {
    /// Rejects `Event: message-summary` with `489 Bad Event` and never sends `SUBSCRIBE`.
    #[default]
    Disabled,
    /// Accepts unsolicited out-of-dialog `NOTIFY (Event: message-summary)` without sending `SUBSCRIBE`.
    UnsolicitedOnly,
    /// Explicitly subscribes via `SUBSCRIBE (Event: message-summary)` while registered.
    Solicited,
    /// Hybrid mode: accepts unsolicited `NOTIFY` immediately; if none arrives within `1.5 s` of
    /// `REGISTER`, sends `SUBSCRIBE` and falls back to `UnsolicitedOnly` on `404`/`405`/`489`/`501`.
    Auto,
}

/// SIP account registration lifecycle state (RFC 3261 Section 10).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RegistrationState {
    Unregistered,
    Registering,
    Registered {
        expires_secs: u32,
        refresh_at: Instant,
        expires_at: Instant,
    },
    Unregistering,
    Failed {
        status_code: Option<u16>,
        reason: String,
    },
}

/// RFC 3261 Section 12 dialog identifier.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct DialogId {
    pub call_id: String,
    pub local_tag: String,
    pub remote_tag: String,
}

/// Direction of a SIP INVITE call session.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CallDirection {
    Outbound,
    Inbound,
}

/// Call dialog FSM states.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CallState {
    Calling,
    Incoming,
    Ringing,
    Cancelling,
    Established,
    ReInviting,
    Terminating,
    Terminated,
}

/// User Agent configuration parameters.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UaConfig {
    pub username: String,
    pub password: String,
    pub display_name: Option<String>,
    pub domain: String,
    pub registrar_uri: SipUri,
    pub local_host: String,
    pub local_sip_port: u16,
    /// Signaling transport protocol (`UDP`, `TCP`, or `TLS`; default `SipTransport::Udp`).
    pub transport: SipTransport,
    pub expires_secs: u32,
    pub supported_codecs: Vec<RtpCodec>,
    pub timers: RfcTimers,
    /// Optional per-instance entropy seed mixed into Call-IDs, tags, branches, and cnonces
    /// to prevent collisions across process restarts on fixed ports while keeping Sans-I/O determinism (`0` = deterministic default).
    pub instance_seed: u64,
    /// Dedicated 256-bit CSPRNG secret used exclusively for HMAC-SHA256 SDES master key derivation
    /// (never exposed in SIP `Call-ID`, `From` tags, or `Via` branches; populated by `SipEngine` from OS CSPRNG).
    pub crypto_seed: [u8; 32],
    /// Optional RFC 4028 Session-Timers interval in seconds (default `Some(1800)`, `None` disables Session-Timers).
    pub session_expires_secs: Option<u32>,
    /// Minimum acceptable RFC 4028 session interval (`Min-SE`, default `90` seconds).
    pub min_se_secs: u32,
    /// Optional asserted caller identity attached via `P-Asserted-Identity` (RFC 3325).
    pub asserted_identity: Option<NameAddr>,
    /// Optional privacy directive attached via `Privacy` (RFC 3323, e.g., `"id"`).
    pub privacy: Option<String>,
    /// SRTP media encryption policy (`Disabled`, `SdesOptional`, or `SdesRequired`).
    pub srtp_mode: SrtpMode,
    /// Explicit opt-in allowing RFC 4568 SDES `a=crypto:` keys over unencrypted UDP/TCP signaling (default `false`;
    /// strictly for isolated lab/test environments — RFC 4568 §8 requires TLS in production).
    pub allow_insecure_cleartext_sdes: bool,
    /// Custom SIP `User-Agent` header value attached to outbound requests (defaults to [`DEFAULT_USER_AGENT`]).
    pub user_agent: String,
    /// RFC 3842 / RFC 6665 voicemail MWI subscription/notification policy (default [`MwiMode::Disabled`]).
    pub mwi_mode: MwiMode,
    /// Optional explicit SIP URI subscribed to for `Event: message-summary` (defaults to the account AOR).
    pub mwi_target_uri: Option<SipUri>,
    /// Requested expiry interval in seconds for outbound MWI `SUBSCRIBE` dialogs (default `3600`, minimum `60`).
    pub mwi_expires_secs: u32,
    /// When `true` (default), sends a companion `Event: presence` (RFC 3863/4480 PIDF) subscription
    /// alongside each RFC 4235 `Event: dialog` BLF target so unregistered peers report `Offline`.
    pub blf_presence_enabled: bool,
    /// Enables RFC 3428 SIP `MESSAGE` advertisement in `Allow`, inbound `200 OK` handling, and outbound `send_message` (default `true`).
    pub messaging_enabled: bool,
}

impl UaConfig {
    /// Creates a `UaConfig` with standard defaults (300 s expiry, PCMU/PCMA/DTMF, RFC 3261 timers, 1800 s Session-Timers).
    pub fn new(
        username: impl Into<String>,
        password: impl Into<String>,
        domain: impl Into<String>,
        registrar_uri: SipUri,
        local_host: impl Into<String>,
        local_sip_port: u16,
    ) -> Self {
        Self {
            username: username.into(),
            password: password.into(),
            display_name: None,
            domain: domain.into(),
            registrar_uri,
            local_host: local_host.into(),
            local_sip_port,
            transport: SipTransport::Udp,
            expires_secs: 300,
            supported_codecs: vec![
                RtpCodec::pcmu(),
                RtpCodec::pcma(),
                RtpCodec::cn(),
                RtpCodec::telephone_event(101),
            ],
            timers: RfcTimers::default(),
            instance_seed: 0,
            crypto_seed: [0u8; 32],
            session_expires_secs: Some(1800),
            min_se_secs: 90,
            asserted_identity: None,
            privacy: None,
            srtp_mode: SrtpMode::Disabled,
            allow_insecure_cleartext_sdes: false,
            user_agent: DEFAULT_USER_AGENT.to_string(),
            mwi_mode: MwiMode::Disabled,
            mwi_target_uri: None,
            mwi_expires_secs: DEFAULT_MWI_EXPIRES_SECS,
            blf_presence_enabled: true,
            messaging_enabled: true,
        }
    }

    /// Sets the SIP signaling transport protocol (`Udp`, `Tcp`, or `Tls`).
    pub fn with_transport(mut self, transport: SipTransport) -> Self {
        self.transport = transport;
        self
    }

    /// Sets an explicit instance seed for unique Call-ID, tag, branch, and Digest `cnonce` generation across restarts.
    pub fn with_instance_seed(mut self, seed: u64) -> Self {
        self.instance_seed = seed;
        self
    }

    /// Injects a 256-bit OS CSPRNG secret exclusively for HMAC-SHA256 SDES master key derivation.
    pub fn with_crypto_seed(mut self, seed: [u8; 32]) -> Self {
        self.crypto_seed = seed;
        self
    }

    /// Configures RFC 4028 Session-Timers (`Session-Expires` and `Min-SE`).
    pub fn with_session_timers(
        mut self,
        session_expires_secs: Option<u32>,
        min_se_secs: u32,
    ) -> Self {
        self.session_expires_secs = session_expires_secs;
        self.min_se_secs = min_se_secs.max(1);
        self
    }

    /// Configures optional `P-Asserted-Identity` and `Privacy` headers on outbound calls.
    pub fn with_caller_identity(
        mut self,
        asserted_identity: Option<NameAddr>,
        privacy: Option<String>,
    ) -> Self {
        self.asserted_identity = asserted_identity;
        self.privacy = privacy;
        self
    }

    /// Configures the SRTP media encryption mode (`Disabled`, `SdesOptional`, or `SdesRequired`).
    pub fn with_srtp_mode(mut self, srtp_mode: SrtpMode) -> Self {
        self.srtp_mode = srtp_mode;
        self
    }

    /// Allows SDES `a=crypto:` key exchange over unencrypted UDP/TCP signaling (default `false`; lab/test use only).
    pub fn with_allow_insecure_cleartext_sdes(mut self, allow: bool) -> Self {
        self.allow_insecure_cleartext_sdes = allow;
        self
    }

    /// Overrides the SIP `User-Agent` header value attached to outbound requests (defaults to [`DEFAULT_USER_AGENT`]).
    pub fn with_user_agent(mut self, user_agent: impl Into<String>) -> Self {
        self.user_agent = sanitize_user_agent(&user_agent.into());
        self
    }

    /// Returns the sanitized `User-Agent` header string, falling back to [`DEFAULT_USER_AGENT`] if empty.
    pub fn effective_user_agent(&self) -> String {
        sanitize_user_agent(&self.user_agent)
    }

    /// Configures the RFC 3842 / RFC 6665 voicemail MWI operating mode.
    pub fn with_mwi_mode(mut self, mode: MwiMode) -> Self {
        self.mwi_mode = mode;
        self
    }

    /// Overrides the target SIP URI used for outbound `SUBSCRIBE (Event: message-summary)`.
    pub fn with_mwi_target_uri(mut self, target: Option<SipUri>) -> Self {
        self.mwi_target_uri = target;
        self
    }

    /// Sets the requested expiry interval (in seconds, minimum `60`) for outbound MWI subscriptions.
    pub fn with_mwi_expires_secs(mut self, expires_secs: u32) -> Self {
        self.mwi_expires_secs = expires_secs.max(MIN_MWI_EXPIRES_SECS);
        self
    }

    /// Enables or disables companion `Event: presence` (PIDF/RPID) subscriptions for BLF targets.
    pub fn with_blf_presence(mut self, enabled: bool) -> Self {
        self.blf_presence_enabled = enabled;
        self
    }

    /// Enables or disables RFC 3428 SIP `MESSAGE` support (`Allow` advertisement, inbound UAS `200 OK`, and outbound `send_message`).
    pub fn with_messaging(mut self, enabled: bool) -> Self {
        self.messaging_enabled = enabled;
        self
    }

    pub(crate) fn allow_methods_header(&self) -> &'static str {
        if self.messaging_enabled {
            ALLOW_METHODS_WITH_MESSAGE
        } else {
            ALLOW_METHODS_BASE
        }
    }

    /// Evaluates the effective SRTP mode enforcing RFC 4568 §8 (SDES requires TLS unless explicitly overridden).
    pub fn effective_srtp_mode(&self) -> Result<SrtpMode, SipError> {
        let sdes_transport_allowed =
            self.transport == SipTransport::Tls || self.allow_insecure_cleartext_sdes;
        match self.srtp_mode {
            SrtpMode::Disabled => Ok(SrtpMode::Disabled),
            SrtpMode::SdesOptional => {
                if sdes_transport_allowed {
                    Ok(SrtpMode::SdesOptional)
                } else {
                    Ok(SrtpMode::Disabled)
                }
            }
            SrtpMode::SdesRequired => {
                if sdes_transport_allowed {
                    Ok(SrtpMode::SdesRequired)
                } else {
                    Err(SipError::TransactionError(
                        "SrtpMode::SdesRequired requires SipTransport::Tls unless allow_insecure_cleartext_sdes is explicitly enabled".to_string(),
                    ))
                }
            }
        }
    }

    fn aor_uri(&self) -> SipUri {
        SipUri::new(self.domain.clone()).with_user(self.username.clone())
    }

    fn contact_uri(&self) -> SipUri {
        SipUri::new(self.local_host.clone())
            .with_user(self.username.clone())
            .with_port(self.local_sip_port)
            .with_param("transport", Some(self.transport.uri_param().to_string()))
    }

    fn local_from_name_addr(&self) -> NameAddr {
        let mut addr = NameAddr::new(self.aor_uri());
        if let Some(dn) = &self.display_name {
            addr = addr.with_display_name(dn.clone());
        }
        addr
    }
}

/// Terminal RFC 3428 delivery outcome of an outbound SIP `MESSAGE`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MessageDeliveryStatus {
    /// `200 OK` — final recipient accepted the message.
    Delivered,
    /// `202 Accepted` (or other `2xx`) — store-and-forward / B2BUA PBX accepted the message for processing.
    Accepted,
    /// `3xx`–`6xx` failure response, Timer F transaction timeout, or local validation failure.
    Failed,
}

/// High-level dialog and registration events emitted by [`UserAgent`].
#[derive(Debug, Clone, PartialEq, Eq)]
#[allow(clippy::large_enum_variant)]
pub enum UaEvent {
    RegistrationChanged(RegistrationState),
    MessageSummaryUpdated(MessageSummary),
    BlfUpdated {
        target: SipUri,
        status: BlfStatus,
        remote_uri: Option<String>,
        remote_display: Option<String>,
        pickup_replaces: Option<ReplacesHeader>,
        note: Option<String>,
    },
    IncomingCall {
        call_id: String,
        from: NameAddr,
        to: NameAddr,
        remote_sdp: Option<SdpSession>,
        caller_identity: Option<CallerIdentity>,
        replaces_call_id: Option<String>,
    },
    CallRinging {
        call_id: String,
        status_code: u16,
        early_sdp: Option<SdpSession>,
    },
    CallEstablished {
        call_id: String,
        local_sdp: SdpSession,
        remote_sdp: SdpSession,
        negotiated_codecs: Vec<RtpCodec>,
    },
    CallMediaUpdated {
        call_id: String,
        local_sdp: SdpSession,
        remote_sdp: SdpSession,
        negotiated_codecs: Vec<RtpCodec>,
    },
    CallHoldChanged {
        call_id: String,
        local_hold: bool,
        remote_hold: bool,
    },
    CallTransferRequested {
        call_id: String,
        refer_to: SipUri,
        referred_by: Option<NameAddr>,
        replaces: Option<ReplacesHeader>,
    },
    TransferNotify {
        call_id: String,
        status_code: u16,
        reason: String,
        terminated: bool,
    },
    DtmfReceived {
        call_id: String,
        digit: char,
        duration_ms: u32,
    },
    /// Delivery status of an outbound SIP `MESSAGE` (RFC 3428).
    MessageStatus {
        message_id: String,
        status: MessageDeliveryStatus,
        status_code: Option<u16>,
        reason: String,
    },
    /// Inbound SIP `MESSAGE` (`text/plain`) accepted with `200 OK` (RFC 3428).
    MessageReceived {
        from: NameAddr,
        to: NameAddr,
        content_type: String,
        body: String,
        /// Populated if the `MESSAGE` matched an active `INVITE` dialog (e.g. PBX `SendText()`).
        call_id: Option<String>,
    },
    CallTerminated {
        call_id: String,
        status_code: Option<u16>,
        reason: String,
        reason_header: Option<ReasonHeader>,
        answered_elsewhere: bool,
    },
    ProtocolWarning(String),
}

#[derive(Debug, Clone, Default)]
struct AuthRetryState {
    www_attempts: u8,
    proxy_attempts: u8,
    www_header: Option<String>,
    proxy_header: Option<String>,
}

impl AuthRetryState {
    fn reset(&mut self) {
        self.www_attempts = 0;
        self.proxy_attempts = 0;
        self.www_header = None;
        self.proxy_header = None;
    }

    fn reset_attempts(&mut self) {
        self.www_attempts = 0;
        self.proxy_attempts = 0;
    }

    fn attempts_for(&self, status_code: u16) -> u8 {
        if status_code == 407 {
            self.proxy_attempts
        } else {
            self.www_attempts
        }
    }

    fn record_retry(&mut self, status_code: u16, header_value: String) {
        if status_code == 407 {
            self.proxy_attempts = self.proxy_attempts.saturating_add(1);
            self.proxy_header = Some(header_value);
        } else {
            self.www_attempts = self.www_attempts.saturating_add(1);
            self.www_header = Some(header_value);
        }
    }

    fn apply(&self, headers: &mut crate::sip::Headers) {
        if let Some(val) = &self.www_header {
            headers.set("Authorization", val.clone());
        }
        if let Some(val) = &self.proxy_header {
            headers.set("Proxy-Authorization", val.clone());
        }
    }
}

#[derive(Debug, Clone)]
enum AuthAction {
    Reset,
    Keep,
    Retry(u16, String),
}

#[derive(Debug, Clone)]
struct PendingReInviteRollback {
    prev_local_sdp: Option<SdpSession>,
    prev_sdp_version: u64,
    prev_local_hold: bool,
    prev_local_rtp_port: u16,
}

#[derive(Debug, Clone)]
struct RegisterSession {
    call_id: String,
    local_tag: String,
    cseq: u32,
    active_tx: Option<TransactionId>,
    auth: AuthRetryState,
    interval_too_brief_retried: bool,
    pending_expires: u32,
}

#[derive(Debug, Clone)]
struct MwiSession {
    call_id: String,
    local_tag: String,
    remote_tag: Option<String>,
    remote_target: Option<SipUri>,
    route_set: Vec<SipUri>,
    cseq: u32,
    remote_cseq: Option<u32>,
    active_tx: Option<TransactionId>,
    pending_expires: u32,
    auth: AuthRetryState,
    interval_too_brief_retried: bool,
    subscribe_due_at: Option<Instant>,
    passive_unsolicited_latched: bool,
    last_summary: Option<MessageSummary>,
}

impl MwiSession {
    fn reset_dialog(&mut self, call_id: String, local_tag: String) {
        self.call_id = call_id;
        self.local_tag = local_tag;
        self.remote_tag = None;
        self.remote_target = None;
        self.route_set.clear();
        self.cseq = 0;
        self.remote_cseq = None;
        self.active_tx = None;
        self.pending_expires = 0;
        self.auth.reset();
        self.interval_too_brief_retried = false;
        self.subscribe_due_at = None;
        self.passive_unsolicited_latched = false;
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum BlfSubKind {
    Dialog,
    Presence,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum DialogLegOutcome {
    Pending,
    Active,
    Unsupported { detail: String },
    Unavailable { detail: String },
    OfflineTransient,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum PresenceLegOutcome {
    Unknown,
    Open {
        dnd: bool,
        busy_fallback: bool,
        note: Option<String>,
    },
    Closed {
        note: Option<String>,
    },
    Unsupported {
        detail: String,
    },
    Unavailable {
        detail: String,
    },
    OfflineTransient,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct BlfSnapshot {
    status: BlfStatus,
    remote_uri: Option<String>,
    remote_display: Option<String>,
    pickup_replaces: Option<ReplacesHeader>,
    note: Option<String>,
}

#[derive(Debug, Clone)]
struct PeerSubDialog {
    call_id: String,
    local_tag: String,
    remote_tag: Option<String>,
    remote_target: Option<SipUri>,
    route_set: Vec<SipUri>,
    cseq: u32,
    remote_cseq: Option<u32>,
    active_tx: Option<TransactionId>,
    pending_expires: u32,
    auth: AuthRetryState,
    interval_too_brief_retried: bool,
    subscribe_due_at: Option<Instant>,
    error_backoff_step: u8,
    halted_until_reregister: bool,
}

impl PeerSubDialog {
    fn new(call_id: String, local_tag: String) -> Self {
        Self {
            call_id,
            local_tag,
            remote_tag: None,
            remote_target: None,
            route_set: Vec::new(),
            cseq: 0,
            remote_cseq: None,
            active_tx: None,
            pending_expires: 0,
            auth: AuthRetryState::default(),
            interval_too_brief_retried: false,
            subscribe_due_at: None,
            error_backoff_step: 0,
            halted_until_reregister: false,
        }
    }

    fn reset_dialog(&mut self, call_id: String, local_tag: String) {
        self.call_id = call_id;
        self.local_tag = local_tag;
        self.remote_tag = None;
        self.remote_target = None;
        self.route_set.clear();
        self.cseq = 0;
        self.remote_cseq = None;
        self.active_tx = None;
        self.pending_expires = 0;
        self.auth.reset();
        self.interval_too_brief_retried = false;
        self.subscribe_due_at = None;
    }

    fn can_auto_start(&self) -> bool {
        !self.halted_until_reregister
            && self.remote_tag.is_none()
            && self.active_tx.is_none()
            && self.subscribe_due_at.is_none()
    }
}

#[derive(Debug, Clone)]
struct BlfSubSession {
    target_uri: SipUri,
    dialog: PeerSubDialog,
    presence: Option<PeerSubDialog>,
    dialog_outcome: DialogLegOutcome,
    presence_outcome: PresenceLegOutcome,
    unsubscribing: bool,
    last_version: Option<u32>,
    dialogs: Vec<BlfDialogEntry>,
    last_emitted: Option<BlfSnapshot>,
}

impl BlfSubSession {
    fn leg(&self, kind: BlfSubKind) -> Option<&PeerSubDialog> {
        match kind {
            BlfSubKind::Dialog => Some(&self.dialog),
            BlfSubKind::Presence => self.presence.as_ref(),
        }
    }

    fn leg_mut(&mut self, kind: BlfSubKind) -> Option<&mut PeerSubDialog> {
        match kind {
            BlfSubKind::Dialog => Some(&mut self.dialog),
            BlfSubKind::Presence => self.presence.as_mut(),
        }
    }

    fn has_active_leg_or_tx(&self) -> bool {
        self.dialog.active_tx.is_some()
            || self.dialog.remote_tag.is_some()
            || self
                .presence
                .as_ref()
                .is_some_and(|p| p.active_tx.is_some() || p.remote_tag.is_some())
    }

    fn reset_all(&mut self, d_cid: String, d_ltag: String, p_cid: String, p_ltag: String) {
        self.dialog.reset_dialog(d_cid, d_ltag);
        self.dialog.error_backoff_step = 0;
        self.dialog.halted_until_reregister = false;
        if let Some(pres) = &mut self.presence {
            pres.reset_dialog(p_cid, p_ltag);
            pres.error_backoff_step = 0;
            pres.halted_until_reregister = false;
        }
        self.dialog_outcome = DialogLegOutcome::Pending;
        self.presence_outcome = PresenceLegOutcome::Unknown;
        self.last_version = None;
        self.dialogs.clear();
    }
}

#[derive(Debug, Clone)]
struct Pending2xxAck {
    response: SipResponse,
    next_send_at: Instant,
    interval: Duration,
    deadline: Instant,
}

#[derive(Debug, Clone)]
struct PendingReliable1xx {
    response: SipResponse,
    rseq: u32,
    invite_cseq: u32,
    next_send_at: Instant,
    interval: Duration,
    deadline: Instant,
}

#[derive(Debug, Clone)]
struct PendingGlareRetry {
    due_at: Instant,
    ip: String,
    rtp_port: u16,
    desired_local_hold: bool,
    attempts: u8,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PendingAckSdpKind {
    InitialInvite,
    ReInvite,
}

#[derive(Debug, Clone)]
enum CallTxKind {
    Invite,
    ReInvite,
    Cancel,
    Bye,
    Update,
    Prack,
    Refer,
    Notify,
    Info,
}

#[derive(Debug, Clone)]
struct CallSession {
    call_id: String,
    direction: CallDirection,
    state: CallState,
    local_tag: String,
    remote_tag: Option<String>,
    local_uri: SipUri,
    remote_uri: SipUri,
    remote_target: SipUri,
    route_set: Vec<SipUri>,
    local_cseq: u32,
    remote_cseq: Option<u32>,
    local_rtp_port: u16,
    sdp_session_id: String,
    sdp_version: u64,
    local_sdp: Option<SdpSession>,
    remote_sdp: Option<SdpSession>,
    negotiated_codecs: Vec<RtpCodec>,
    local_crypto: Vec<SdesCryptoAttr>,
    negotiated_srtp: Option<NegotiatedSrtp>,
    local_hold: bool,
    remote_hold: bool,
    local_rseq: u32,
    pending_reliable_1xx: Option<PendingReliable1xx>,
    last_remote_rseq: Option<u32>,
    session_expires_secs: Option<u32>,
    min_se_secs: u32,
    session_refresher_is_local: bool,
    session_refresh_at: Option<Instant>,
    session_expire_at: Option<Instant>,
    session_timer_retries: u8,
    cancel_deadline: Option<Instant>,
    cancel_2xx_received: bool,
    bye_deadline: Option<Instant>,
    pending_reinvite_rollback: Option<PendingReInviteRollback>,
    pending_glare_retry: Option<PendingGlareRetry>,
    glare_attempts: u8,
    replaces_header: Option<ReplacesHeader>,
    active_invite_tx: Option<TransactionId>,
    active_invite_req: Option<SipRequest>,
    active_update_tx: Option<TransactionId>,
    active_update_req: Option<SipRequest>,
    active_refer_uri: Option<SipUri>,
    active_info_payload: Option<(char, u32)>,
    active_bye_tx: Option<TransactionId>,
    inbound_invite_tx: Option<TransactionId>,
    inbound_invite_req: Option<SipRequest>,
    inbound_invite_branch: Option<String>,
    pending_cancel: bool,
    pending_cancel_reason: Option<ReasonHeader>,
    received_provisional: bool,
    invite_auth: AuthRetryState,
    bye_auth: AuthRetryState,
    update_auth: AuthRetryState,
    refer_auth: AuthRetryState,
    info_auth: AuthRetryState,
    last_ack_for_2xx: Option<SipRequest>,
    awaiting_ack: Option<Pending2xxAck>,
    awaiting_ack_sdp: Option<PendingAckSdpKind>,
}

impl CallSession {
    fn dialog_id(&self) -> Option<DialogId> {
        self.remote_tag.as_ref().map(|rt| DialogId {
            call_id: self.call_id.clone(),
            local_tag: self.local_tag.clone(),
            remote_tag: rt.clone(),
        })
    }

    fn remote_name_addr(&self) -> NameAddr {
        let mut addr = NameAddr::new(self.remote_uri.clone());
        if let Some(tag) = &self.remote_tag {
            addr = addr.with_tag(tag.clone());
        }
        addr
    }

    fn local_name_addr(&self, display_name: Option<&str>) -> NameAddr {
        let mut addr = NameAddr::new(self.local_uri.clone()).with_tag(self.local_tag.clone());
        if let Some(dn) = display_name {
            addr = addr.with_display_name(dn);
        }
        addr
    }
}

#[derive(Debug, Clone)]
struct OutboundMessageTask {
    message_id: String,
    target_key: String,
    target_uri: SipUri,
    call_id: String,
    local_tag: String,
    cseq: u32,
    content_type: String,
    body: Vec<u8>,
    auth: AuthRetryState,
}

/// Sans-I/O SIP User Agent combining RFC 3261 transactions, account registration, and call dialogs.
#[derive(Debug)]
pub struct UserAgent {
    config: UaConfig,
    transactions: TransactionManager,
    reg_state: RegistrationState,
    reg_session: RegisterSession,
    mwi_session: MwiSession,
    blf_order: Vec<String>,
    blf_sessions: HashMap<String, BlfSubSession>,
    tx_to_blf: HashMap<TransactionId, (String, BlfSubKind)>,
    active_msg_txs: HashMap<TransactionId, OutboundMessageTask>,
    udp_msg_in_flight: HashMap<String, TransactionId>,
    udp_msg_queues: HashMap<String, VecDeque<OutboundMessageTask>>,
    calls: HashMap<String, CallSession>,
    tx_to_call: HashMap<TransactionId, (String, CallTxKind)>,
    pending_events: VecDeque<UaEvent>,
    id_counter: u64,
}

impl Drop for UserAgent {
    fn drop(&mut self) {
        zeroize_bytes(&mut self.config.crypto_seed);
    }
}

impl UserAgent {
    /// Creates a new [`UserAgent`] initialized in [`RegistrationState::Unregistered`].
    pub fn new(config: UaConfig) -> Self {
        let eff = effective_instance_seed(&config);
        let seed_part = format!("-{:08x}", (eff & 0xffff_ffff) as u32);
        let reg_call_id = format!(
            "bm-reg-{}{seed_part}@{}",
            config.local_sip_port, config.local_host
        );
        let reg_tag = format!("bm-rtag-{}{seed_part}", config.local_sip_port);
        let mwi_call_id = format!(
            "bm-mwi-{}{seed_part}@{}",
            config.local_sip_port, config.local_host
        );
        let mwi_tag = format!("bm-mtag-{}{seed_part}", config.local_sip_port);
        let timers = config.timers;
        Self {
            config,
            transactions: TransactionManager::new(timers),
            reg_state: RegistrationState::Unregistered,
            reg_session: RegisterSession {
                call_id: reg_call_id,
                local_tag: reg_tag,
                cseq: 0,
                active_tx: None,
                auth: AuthRetryState::default(),
                interval_too_brief_retried: false,
                pending_expires: 0,
            },
            mwi_session: MwiSession {
                call_id: mwi_call_id,
                local_tag: mwi_tag,
                remote_tag: None,
                remote_target: None,
                route_set: Vec::new(),
                cseq: 0,
                remote_cseq: None,
                active_tx: None,
                pending_expires: 0,
                auth: AuthRetryState::default(),
                interval_too_brief_retried: false,
                subscribe_due_at: None,
                passive_unsolicited_latched: false,
                last_summary: None,
            },
            blf_order: Vec::new(),
            blf_sessions: HashMap::new(),
            tx_to_blf: HashMap::new(),
            active_msg_txs: HashMap::new(),
            udp_msg_in_flight: HashMap::new(),
            udp_msg_queues: HashMap::new(),
            calls: HashMap::new(),
            tx_to_call: HashMap::new(),
            pending_events: VecDeque::new(),
            id_counter: 1,
        }
    }

    /// Returns the current User Agent configuration.
    pub fn config(&self) -> &UaConfig {
        &self.config
    }

    /// Returns the latest parsed RFC 3842 Message Waiting Indication summary, if any arrived.
    pub fn message_summary(&self) -> Option<&MessageSummary> {
        self.mwi_session.last_summary.as_ref()
    }

    /// Returns the configured SIP signaling transport (`Udp`, `Tcp`, or `Tls`).
    pub fn transport(&self) -> SipTransport {
        self.config.transport
    }

    /// Returns the current SIP registration state.
    pub fn registration_state(&self) -> &RegistrationState {
        &self.reg_state
    }

    /// Returns the currently non-terminated call IDs tracked by this User Agent.
    pub fn active_call_ids(&self) -> Vec<String> {
        self.calls
            .iter()
            .filter(|(_, call)| {
                !matches!(call.state, CallState::Terminating | CallState::Terminated)
            })
            .map(|(cid, _)| cid.clone())
            .collect()
    }

    /// Returns the FSM state of a tracked call, if present.
    pub fn call_state(&self, call_id: &str) -> Option<CallState> {
        self.calls.get(call_id).map(|c| c.state)
    }

    /// Returns the established RFC 3261 dialog identifier for `call_id`, if a remote tag is known.
    pub fn dialog_id(&self, call_id: &str) -> Option<DialogId> {
        self.calls.get(call_id).and_then(CallSession::dialog_id)
    }

    /// Returns `(local_hold, remote_hold)` for an active call, if present.
    pub fn hold_state(&self, call_id: &str) -> Option<(bool, bool)> {
        self.calls
            .get(call_id)
            .map(|c| (c.local_hold, c.remote_hold))
    }

    /// Returns the negotiated SDP audio codecs for `call_id`, if any have been intersected.
    pub fn negotiated_codecs(&self, call_id: &str) -> Option<&[RtpCodec]> {
        self.calls
            .get(call_id)
            .map(|c| c.negotiated_codecs.as_slice())
    }

    /// Returns the bound local RTP port associated with `call_id`, if assigned.
    pub fn local_rtp_port(&self, call_id: &str) -> Option<u16> {
        self.calls.get(call_id).map(|c| c.local_rtp_port)
    }

    /// Returns the most recently received remote SDP offer/answer for `call_id`, if present.
    pub fn remote_sdp(&self, call_id: &str) -> Option<&SdpSession> {
        self.calls.get(call_id).and_then(|c| c.remote_sdp.as_ref())
    }

    /// Returns the negotiated SRTP security parameters (RFC 4568 SDES keys) for `call_id`, if active.
    pub fn negotiated_srtp(&self, call_id: &str) -> Option<&NegotiatedSrtp> {
        self.calls
            .get(call_id)
            .and_then(|c| c.negotiated_srtp.as_ref())
    }

    fn generate_sdes_candidates(&mut self, call_id: &str) -> Vec<SdesCryptoAttr> {
        let ctx1 = format!(
            "bmsip-sdes-v2|AES_CM_128_HMAC_SHA1_80|{call_id}|{}|{}:{}",
            self.id_counter, self.config.local_host, self.config.local_sip_port
        );
        self.id_counter = self.id_counter.wrapping_add(1);
        let ctx2 = format!(
            "bmsip-sdes-v2|AES_CM_128_HMAC_SHA1_32|{call_id}|{}|{}:{}",
            self.id_counter, self.config.local_host, self.config.local_sip_port
        );
        self.id_counter = self.id_counter.wrapping_add(1);
        vec![
            SdesCryptoAttr::derive_from_secret(
                1,
                SrtpSuite::AesCm128HmacSha1_80,
                &self.config.crypto_seed,
                ctx1.as_bytes(),
            ),
            SdesCryptoAttr::derive_from_secret(
                2,
                SrtpSuite::AesCm128HmacSha1_32,
                &self.config.crypto_seed,
                ctx2.as_bytes(),
            ),
        ]
    }

    #[allow(clippy::too_many_arguments)]
    fn build_local_offer_sdp(
        &self,
        srtp_mode: SrtpMode,
        sdp_sid: &str,
        sdp_version: u64,
        ip: &str,
        rtp_port: u16,
        direction: Direction,
        codecs: Vec<RtpCodec>,
        local_crypto: &[SdesCryptoAttr],
    ) -> SdpSession {
        let (profile, crypto) = match srtp_mode {
            SrtpMode::Disabled => (SdpMediaProfile::RtpAvp, Vec::new()),
            SrtpMode::SdesOptional => (SdpMediaProfile::RtpAvp, local_crypto.to_vec()),
            SrtpMode::SdesRequired => (SdpMediaProfile::RtpSavp, local_crypto.to_vec()),
        };
        SdpSession {
            origin_username: self.config.username.clone(),
            session_id: sdp_sid.to_string(),
            session_version: sdp_version.to_string(),
            connection_ip: ip.to_string(),
            audio_port: rtp_port,
            profile,
            direction,
            codecs,
            ptime: Some(20),
            crypto,
            rtcp_port: None,
            rtcp_ip: None,
            rtcp_mux: false,
        }
    }

    /// Drains queued [`UaEvent`]s emitted by synchronous command methods (`answer`, `hangup`, etc.).
    pub fn drain_events(&mut self) -> Vec<UaEvent> {
        self.pending_events.drain(..).collect()
    }

    /// Initiates or refreshes SIP account `REGISTER` with `config.expires_secs`.
    pub fn register(&mut self, now: Instant) -> Result<(), SipError> {
        self.reg_session.interval_too_brief_retried = false;
        self.start_register_with_expires(self.config.expires_secs, AuthAction::Reset, now)?;
        self.set_registration_state(RegistrationState::Registering);
        Ok(())
    }

    /// Initiates SIP de-registration (`REGISTER` with `Expires: 0`) and terminates any active MWI/BLF subscriptions.
    pub fn unregister(&mut self, now: Instant) -> Result<(), SipError> {
        self.mwi_session.subscribe_due_at = None;
        self.mwi_session.passive_unsolicited_latched = false;
        if self.mwi_session.remote_tag.is_some() && self.config.mwi_mode != MwiMode::Disabled {
            let _ = self.start_mwi_subscribe(0, AuthAction::Keep, now);
        }
        let blf_keys = self.blf_order.clone();
        for key in blf_keys {
            let (unsub_pres, unsub_dlg) = self
                .blf_sessions
                .get_mut(&key)
                .map(|s| {
                    s.dialog.subscribe_due_at = None;
                    let pres_ok = s.presence.as_mut().is_some_and(|p| {
                        p.subscribe_due_at = None;
                        p.remote_tag.is_some() && !s.unsubscribing
                    });
                    let dlg_ok = s.dialog.remote_tag.is_some() && !s.unsubscribing;
                    (pres_ok, dlg_ok)
                })
                .unwrap_or((false, false));
            if unsub_pres {
                let _ =
                    self.start_blf_subscribe(&key, BlfSubKind::Presence, 0, AuthAction::Keep, now);
            }
            if unsub_dlg {
                let _ =
                    self.start_blf_subscribe(&key, BlfSubKind::Dialog, 0, AuthAction::Keep, now);
            }
        }
        self.reg_session.interval_too_brief_retried = false;
        self.start_register_with_expires(0, AuthAction::Reset, now)?;
        self.set_registration_state(RegistrationState::Unregistering);
        Ok(())
    }

    /// Triggers an immediate RFC 6665 `SUBSCRIBE (Event: message-summary)` when registered and MWI is active.
    pub fn refresh_mwi(&mut self, now: Instant) -> Result<(), SipError> {
        if !matches!(self.config.mwi_mode, MwiMode::Solicited | MwiMode::Auto) {
            return Ok(());
        }
        if !matches!(self.reg_state, RegistrationState::Registered { .. }) {
            return Ok(());
        }
        self.mwi_session.subscribe_due_at = None;
        self.mwi_session.passive_unsolicited_latched = false;
        self.mwi_session.interval_too_brief_retried = false;
        self.start_mwi_subscribe(
            self.config.mwi_expires_secs.max(MIN_MWI_EXPIRES_SECS),
            AuthAction::Reset,
            now,
        )
    }

    /// Configures watched RFC 4235 Busy Lamp Field (`Event: dialog`) target URIs (`<= MAX_BLF_TARGETS`).
    ///
    /// Newly added targets are subscribed immediately if currently registered; removed active
    /// targets receive a clean `SUBSCRIBE (Expires: 0)` teardown.
    pub fn set_blf_targets(&mut self, targets: Vec<SipUri>, now: Instant) -> Result<(), SipError> {
        let mut desired: Vec<(String, SipUri)> = Vec::new();
        for uri in targets {
            let key = normalize_blf_key(&uri);
            if !desired.iter().any(|(k, _)| k == &key) {
                desired.push((key, uri));
            }
        }
        if desired.len() > MAX_BLF_TARGETS {
            return Err(SipError::ParseError(format!(
                "BLF target count {} exceeds MAX_BLF_TARGETS ({MAX_BLF_TARGETS})",
                desired.len()
            )));
        }

        let registered = matches!(self.reg_state, RegistrationState::Registered { .. });

        let existing_keys = self.blf_order.clone();
        for key in existing_keys {
            if desired.iter().any(|(k, _)| k == &key) {
                continue;
            }
            let (unsub_pres, unsub_dlg) = if registered {
                self.blf_sessions
                    .get(&key)
                    .map(|s| {
                        if s.unsubscribing {
                            (false, false)
                        } else {
                            (
                                s.presence.as_ref().is_some_and(|p| p.remote_tag.is_some()),
                                s.dialog.remote_tag.is_some(),
                            )
                        }
                    })
                    .unwrap_or((false, false))
            } else {
                (false, false)
            };
            if unsub_pres || unsub_dlg {
                if let Some(s) = self.blf_sessions.get_mut(&key) {
                    s.unsubscribing = true;
                    s.dialog.subscribe_due_at = None;
                    s.dialog.interval_too_brief_retried = false;
                    if let Some(pres) = &mut s.presence {
                        pres.subscribe_due_at = None;
                        pres.interval_too_brief_retried = false;
                    }
                    s.dialogs.clear();
                }
                if unsub_pres {
                    let _ = self.start_blf_subscribe(
                        &key,
                        BlfSubKind::Presence,
                        0,
                        AuthAction::Reset,
                        now,
                    );
                }
                if unsub_dlg {
                    let _ = self.start_blf_subscribe(
                        &key,
                        BlfSubKind::Dialog,
                        0,
                        AuthAction::Reset,
                        now,
                    );
                }
            } else {
                self.remove_blf_session(&key);
            }
        }

        for (key, uri) in desired {
            let existing_unsub = self.blf_sessions.get(&key).is_some_and(|s| s.unsubscribing);
            if existing_unsub {
                let d_cid = self.next_call_id();
                let d_ltag = self.next_tag();
                let p_cid = self.next_call_id();
                let p_ltag = self.next_tag();
                if let Some(s) = self.blf_sessions.get_mut(&key) {
                    if let Some(old_tx) = s.dialog.active_tx.take() {
                        self.tx_to_blf.remove(&old_tx);
                    }
                    if let Some(pres) = &mut s.presence {
                        if let Some(old_tx) = pres.active_tx.take() {
                            self.tx_to_blf.remove(&old_tx);
                        }
                    }
                    s.target_uri = uri;
                    s.unsubscribing = false;
                    s.last_emitted = None;
                    if self.config.blf_presence_enabled && s.presence.is_none() {
                        s.presence = Some(PeerSubDialog::new(p_cid.clone(), p_ltag.clone()));
                    } else if !self.config.blf_presence_enabled {
                        s.presence = None;
                    }
                    s.reset_all(d_cid, d_ltag, p_cid, p_ltag);
                }
            } else if let Some(s) = self.blf_sessions.get_mut(&key) {
                s.target_uri = uri;
                if self.config.blf_presence_enabled && s.presence.is_none() {
                    let p_cid = self.next_call_id();
                    let p_ltag = self.next_tag();
                    if let Some(s) = self.blf_sessions.get_mut(&key) {
                        s.presence = Some(PeerSubDialog::new(p_cid, p_ltag));
                    }
                }
            } else {
                let d_cid = self.next_call_id();
                let d_ltag = self.next_tag();
                let presence = if self.config.blf_presence_enabled {
                    let p_cid = self.next_call_id();
                    let p_ltag = self.next_tag();
                    Some(PeerSubDialog::new(p_cid, p_ltag))
                } else {
                    None
                };
                self.blf_order.push(key.clone());
                self.blf_sessions.insert(
                    key.clone(),
                    BlfSubSession {
                        target_uri: uri,
                        dialog: PeerSubDialog::new(d_cid, d_ltag),
                        presence,
                        dialog_outcome: DialogLegOutcome::Pending,
                        presence_outcome: PresenceLegOutcome::Unknown,
                        unsubscribing: false,
                        last_version: None,
                        dialogs: Vec::new(),
                        last_emitted: None,
                    },
                );
            }

            if registered {
                self.start_blf_legs_if_ready(&key, now);
            }
        }

        Ok(())
    }

    /// Sends an out-of-dialog RFC 3428 SIP `MESSAGE` (`Content-Type` defaults to `text/plain; charset=UTF-8`).
    ///
    /// On UDP, enforces RFC 3428 Section 8 wire-size limit (`<= 1300` bytes) and per-target congestion
    /// queueing (at most one active transaction per normalized peer URI).
    pub fn send_message(
        &mut self,
        message_id: impl Into<String>,
        mut target_uri: SipUri,
        body: impl Into<String>,
        content_type: Option<&str>,
        now: Instant,
    ) -> Result<(), SipError> {
        if !self.config.messaging_enabled {
            return Err(SipError::TransactionError(
                "SIP MESSAGE is disabled in UaConfig".to_string(),
            ));
        }

        let ct = match content_type {
            Some(raw) => {
                let trimmed = raw.trim();
                if trimmed.is_empty() || trimmed.contains('\r') || trimmed.contains('\n') {
                    return Err(SipError::ParseError(
                        "invalid Content-Type header for SIP MESSAGE".to_string(),
                    ));
                }
                trimmed.to_string()
            }
            None => DEFAULT_MESSAGE_CONTENT_TYPE.to_string(),
        };

        let body_bytes = body.into().into_bytes();
        if self.config.transport.is_reliable() && body_bytes.len() > MAX_RELIABLE_MESSAGE_BODY_BYTES
        {
            return Err(SipError::ParseError(format!(
                "SIP MESSAGE body size {} exceeds reliable limit ({MAX_RELIABLE_MESSAGE_BODY_BYTES} bytes)",
                body_bytes.len()
            )));
        }

        // Strip URI headers from the Request-URI / To URI to mirror INVITE/SUBSCRIBE conventions.
        target_uri.headers.clear();
        let target_key = normalize_blf_key(&target_uri);
        let task = OutboundMessageTask {
            message_id: message_id.into(),
            target_key: target_key.clone(),
            target_uri,
            call_id: self.next_call_id(),
            local_tag: self.next_tag(),
            cseq: 1,
            content_type: ct,
            body: body_bytes,
            auth: AuthRetryState::default(),
        };

        if self.config.transport == SipTransport::Udp {
            let probe = self.build_message_request(&task, "z9hG4bK-probe-00000000");
            let wire_len = probe.to_bytes().len();
            if wire_len > MAX_UDP_MESSAGE_WIRE_BYTES {
                return Err(SipError::ParseError(format!(
                    "UDP SIP MESSAGE size {wire_len} exceeds RFC 3428 {MAX_UDP_MESSAGE_WIRE_BYTES}-byte limit"
                )));
            }
            if self.udp_msg_in_flight.contains_key(&target_key) {
                let queue = self.udp_msg_queues.entry(target_key).or_default();
                if queue.len() >= MAX_QUEUED_UDP_MESSAGES_PER_TARGET {
                    return Err(SipError::TransactionError(format!(
                        "per-target UDP MESSAGE queue full (max {MAX_QUEUED_UDP_MESSAGES_PER_TARGET})"
                    )));
                }
                queue.push_back(task);
                return Ok(());
            }
        }

        self.start_message_task(task, now)
    }

    fn build_message_request(&self, task: &OutboundMessageTask, branch: &str) -> SipRequest {
        // RFC 3428 §4: out-of-dialog MESSAGE has no To-tag, no Contact, and byte-exact Content-Length.
        let mut req = SipRequest::new(Method::Message, task.target_uri.clone())
            .with_body(&task.content_type, task.body.clone());
        req.headers.add(
            "Via",
            Via::new(
                self.config.transport.via_proto(),
                format!("{}:{}", self.config.local_host, self.config.local_sip_port),
                branch,
            )
            .to_string(),
        );
        req.headers.set(
            "From",
            self.config
                .local_from_name_addr()
                .with_tag(task.local_tag.clone())
                .to_string(),
        );
        req.headers
            .set("To", NameAddr::new(task.target_uri.clone()).to_string());
        req.headers.set("Call-ID", task.call_id.clone());
        req.headers
            .set("CSeq", CSeq::new(task.cseq, Method::Message).to_string());
        req.headers.set("Max-Forwards", "70");
        req.headers.set("Allow", self.config.allow_methods_header());
        req.headers
            .set("User-Agent", self.config.effective_user_agent());
        task.auth.apply(&mut req.headers);
        req
    }

    fn start_message_task(
        &mut self,
        task: OutboundMessageTask,
        now: Instant,
    ) -> Result<(), SipError> {
        let branch = self.next_branch();
        let req = self.build_message_request(&task, &branch);
        let tx_id = self.transactions.start_client_transaction(req, now)?;
        if self.config.transport == SipTransport::Udp {
            self.udp_msg_in_flight
                .insert(task.target_key.clone(), tx_id.clone());
        }
        self.active_msg_txs.insert(tx_id, task);
        Ok(())
    }

    fn pump_next_udp_message(&mut self, target_key: &str, now: Instant) {
        if self.config.transport != SipTransport::Udp {
            return;
        }
        while let Some(next_task) = self
            .udp_msg_queues
            .get_mut(target_key)
            .and_then(VecDeque::pop_front)
        {
            let empty_now = self
                .udp_msg_queues
                .get(target_key)
                .is_some_and(VecDeque::is_empty);
            if empty_now {
                self.udp_msg_queues.remove(target_key);
            }
            match self.start_message_task(next_task.clone(), now) {
                Ok(()) => return,
                Err(err) => {
                    self.pending_events.push_back(UaEvent::MessageStatus {
                        message_id: next_task.message_id,
                        status: MessageDeliveryStatus::Failed,
                        status_code: None,
                        reason: err.to_string(),
                    });
                }
            }
        }
        self.udp_msg_queues.remove(target_key);
    }

    /// Starts an outbound `INVITE` call with an SDP audio offer and returns its `Call-ID`.
    pub fn dial(
        &mut self,
        mut target_uri: SipUri,
        local_rtp_port: u16,
        now: Instant,
    ) -> Result<String, SipError> {
        // RFC 3515 / RFC 3891: promote any `?Replaces=` URI header parameter on Refer-To into a SIP Replaces header.
        let mut extracted_replaces = None;
        if let Some(pos) = target_uri
            .headers
            .iter()
            .position(|(k, _)| k.eq_ignore_ascii_case("replaces"))
        {
            let (_, val) = target_uri.headers.remove(pos);
            if !val.is_empty() {
                extracted_replaces = Some(ReplacesHeader::parse(&val)?);
            }
        }
        self.dial_internal(target_uri, extracted_replaces, local_rtp_port, now)
    }

    /// Starts an outbound `INVITE` carrying an explicit RFC 3891 `Replaces` header (attended transfer).
    pub fn dial_with_replaces(
        &mut self,
        target_uri: SipUri,
        replaces: ReplacesHeader,
        local_rtp_port: u16,
        now: Instant,
    ) -> Result<String, SipError> {
        self.dial_internal(target_uri, Some(replaces), local_rtp_port, now)
    }

    fn dial_internal(
        &mut self,
        target_uri: SipUri,
        replaces: Option<ReplacesHeader>,
        local_rtp_port: u16,
        now: Instant,
    ) -> Result<String, SipError> {
        let srtp_mode = self.config.effective_srtp_mode()?;
        let call_id = self.next_call_id();
        let local_tag = self.next_tag();
        let sdp_sid = self.next_numeric_id();
        let sdp_version = 1;
        let local_crypto = if matches!(srtp_mode, SrtpMode::SdesOptional | SrtpMode::SdesRequired) {
            self.generate_sdes_candidates(&call_id)
        } else {
            Vec::new()
        };

        let local_sdp = self.build_local_offer_sdp(
            srtp_mode,
            &sdp_sid,
            sdp_version,
            &self.config.local_host,
            local_rtp_port,
            Direction::SendRecv,
            self.config.supported_codecs.clone(),
            &local_crypto,
        );

        let init_se = self
            .config
            .session_expires_secs
            .map(|se| se.max(self.config.min_se_secs));

        let mut call = CallSession {
            call_id: call_id.clone(),
            direction: CallDirection::Outbound,
            state: CallState::Calling,
            local_tag,
            remote_tag: None,
            local_uri: self.config.aor_uri(),
            remote_uri: target_uri.clone(),
            remote_target: target_uri,
            route_set: Vec::new(),
            local_cseq: 1,
            remote_cseq: None,
            local_rtp_port,
            sdp_session_id: sdp_sid,
            sdp_version,
            local_sdp: Some(local_sdp.clone()),
            remote_sdp: None,
            negotiated_codecs: Vec::new(),
            local_crypto,
            negotiated_srtp: None,
            local_hold: false,
            remote_hold: false,
            local_rseq: 0,
            pending_reliable_1xx: None,
            last_remote_rseq: None,
            session_expires_secs: init_se,
            min_se_secs: self.config.min_se_secs.max(1),
            session_refresher_is_local: false,
            session_refresh_at: None,
            session_expire_at: None,
            session_timer_retries: 0,
            cancel_deadline: None,
            cancel_2xx_received: false,
            bye_deadline: None,
            pending_reinvite_rollback: None,
            pending_glare_retry: None,
            glare_attempts: 0,
            replaces_header: replaces,
            active_invite_tx: None,
            active_invite_req: None,
            active_update_tx: None,
            active_update_req: None,
            active_refer_uri: None,
            active_info_payload: None,
            active_bye_tx: None,
            inbound_invite_tx: None,
            inbound_invite_req: None,
            inbound_invite_branch: None,
            pending_cancel: false,
            pending_cancel_reason: None,
            received_provisional: false,
            invite_auth: AuthRetryState::default(),
            bye_auth: AuthRetryState::default(),
            update_auth: AuthRetryState::default(),
            refer_auth: AuthRetryState::default(),
            info_auth: AuthRetryState::default(),
            last_ack_for_2xx: None,
            awaiting_ack: None,
            awaiting_ack_sdp: None,
        };

        let branch = self.next_branch();
        let req = Self::build_invite_request(&self.config, &call, &branch, &local_sdp);
        let tx_id = self
            .transactions
            .start_client_transaction(req.clone(), now)?;
        call.active_invite_tx = Some(tx_id.clone());
        call.active_invite_req = Some(req);

        self.calls.insert(call_id.clone(), call);
        self.tx_to_call
            .insert(tx_id, (call_id.clone(), CallTxKind::Invite));

        Ok(call_id)
    }

    /// Sends `180 Ringing` on an inbound call currently in [`CallState::Incoming`].
    pub fn ring(&mut self, call_id: &str, now: Instant) -> Result<(), SipError> {
        let (tx_id, mut resp) = {
            let call = self
                .calls
                .get(call_id)
                .ok_or_else(|| SipError::TransactionError(format!("unknown call {call_id}")))?;
            if call.direction != CallDirection::Inbound || call.state != CallState::Incoming {
                return Err(SipError::TransactionError(format!(
                    "cannot ring call {call_id} in state {:?}",
                    call.state
                )));
            }
            let tx_id = call.inbound_invite_tx.clone().ok_or_else(|| {
                SipError::TransactionError("missing inbound INVITE tx".to_string())
            })?;
            let req = call.inbound_invite_req.as_ref().ok_or_else(|| {
                SipError::TransactionError("missing inbound INVITE req".to_string())
            })?;
            let resp = req.create_response(180, "Ringing")?;
            (tx_id, resp)
        };

        let contact = NameAddr::new(self.config.contact_uri()).to_string();
        let to_hdr = {
            let mut to = resp.to()?;
            if let Some(call) = self.calls.get(call_id) {
                to.tag = Some(call.local_tag.clone());
            }
            to.to_string()
        };
        resp.headers.set("To", to_hdr);
        resp.headers.set("Contact", contact);
        resp.headers
            .set("Allow", self.config.allow_methods_header());

        let tx_events = self.transactions.send_server_response(&tx_id, resp, now)?;
        self.process_transaction_events(tx_events, now);

        if let Some(call) = self.calls.get_mut(call_id) {
            call.state = CallState::Ringing;
        }
        Ok(())
    }

    /// Sends a reliable provisional response (`180`/`183` with `Require: 100rel` and `RSeq`) per RFC 3262.
    pub fn ring_reliable(
        &mut self,
        call_id: &str,
        status_code: u16,
        reason: &str,
        early_sdp: Option<SdpSession>,
        now: Instant,
    ) -> Result<u32, SipError> {
        if !(101..200).contains(&status_code) {
            return Err(SipError::TransactionError(format!(
                "reliable provisional status must be 101..=199, got {status_code}"
            )));
        }

        let (tx_id, mut resp, rseq, invite_cseq) = {
            let call = self
                .calls
                .get_mut(call_id)
                .ok_or_else(|| SipError::TransactionError(format!("unknown call {call_id}")))?;
            if call.direction != CallDirection::Inbound
                || !matches!(call.state, CallState::Incoming | CallState::Ringing)
            {
                return Err(SipError::TransactionError(format!(
                    "cannot send reliable {status_code} on call {call_id} in state {:?}",
                    call.state
                )));
            }
            if call.pending_reliable_1xx.is_some() {
                return Err(SipError::TransactionError(format!(
                    "previous reliable 1xx response on call {call_id} is still awaiting PRACK"
                )));
            }
            let tx_id = call.inbound_invite_tx.clone().ok_or_else(|| {
                SipError::TransactionError("missing inbound INVITE tx".to_string())
            })?;
            let req = call.inbound_invite_req.as_ref().ok_or_else(|| {
                SipError::TransactionError("missing inbound INVITE req".to_string())
            })?;
            let invite_cseq = req.cseq()?.seq;
            call.local_rseq = call.local_rseq.saturating_add(1).max(1);
            let rseq = call.local_rseq;
            let mut resp = req.create_response(status_code, reason)?;
            if let Some(sdp) = early_sdp {
                call.local_sdp = Some(sdp.clone());
                resp = resp.with_body("application/sdp", sdp.to_string().into_bytes());
            }
            (tx_id, resp, rseq, invite_cseq)
        };

        let contact = NameAddr::new(self.config.contact_uri()).to_string();
        let to_hdr = {
            let mut to = resp.to()?;
            if let Some(call) = self.calls.get(call_id) {
                to.tag = Some(call.local_tag.clone());
            }
            to.to_string()
        };
        resp.headers.set("To", to_hdr);
        resp.headers.set("Contact", contact);
        resp.headers.set("Require", "100rel");
        resp.headers.set("RSeq", rseq.to_string());
        resp.headers
            .set("Allow", self.config.allow_methods_header());
        resp.headers.set("Supported", SUPPORTED_EXTENSIONS);

        let tx_events = self
            .transactions
            .send_server_response(&tx_id, resp.clone(), now)?;
        self.process_transaction_events(tx_events, now);

        let t1 = self
            .config
            .timers
            .t1
            .clamp(Duration::from_millis(1), Duration::from_secs(60));
        if let Some(call) = self.calls.get_mut(call_id) {
            call.pending_reliable_1xx = Some(PendingReliable1xx {
                response: resp,
                rseq,
                invite_cseq,
                next_send_at: now + t1,
                interval: t1,
                deadline: now + t1.saturating_mul(64),
            });
            if call.state == CallState::Incoming {
                call.state = CallState::Ringing;
            }
        }
        Ok(rseq)
    }

    /// Sends an early-media `183 Session Progress` (or `180 Ringing`) carrying a negotiated SDP answer per RFC 3264 / RFC 3960.
    pub fn ring_early_media(
        &mut self,
        call_id: &str,
        status_code: u16,
        local_rtp_port: u16,
        reliable: bool,
        now: Instant,
    ) -> Result<SdpSession, SipError> {
        if !(180..200).contains(&status_code) {
            return Err(SipError::TransactionError(format!(
                "early-media provisional status must be 180..=199, got {status_code}"
            )));
        }
        if local_rtp_port == 0 {
            return Err(SipError::TransactionError(
                "early-media local RTP port must be non-zero".to_string(),
            ));
        }

        let (tx_id, req, remote_sdp_opt, local_tag, sdp_sid, local_hold, peer_requires_100rel) = {
            let call = self
                .calls
                .get(call_id)
                .ok_or_else(|| SipError::TransactionError(format!("unknown call {call_id}")))?;
            if call.direction != CallDirection::Inbound
                || !matches!(call.state, CallState::Incoming | CallState::Ringing)
            {
                return Err(SipError::TransactionError(format!(
                    "cannot send early media on call {call_id} in state {:?}",
                    call.state
                )));
            }
            let tx_id = call.inbound_invite_tx.clone().ok_or_else(|| {
                SipError::TransactionError("missing inbound INVITE tx".to_string())
            })?;
            let req = call.inbound_invite_req.clone().ok_or_else(|| {
                SipError::TransactionError("missing inbound INVITE req".to_string())
            })?;
            let req_100rel = req
                .headers
                .get("Require")
                .is_some_and(|v| v.to_ascii_lowercase().contains("100rel"));
            (
                tx_id,
                req,
                call.remote_sdp.clone(),
                call.local_tag.clone(),
                call.sdp_session_id.clone(),
                call.local_hold,
                req_100rel,
            )
        };

        let srtp_mode = self.config.effective_srtp_mode()?;
        let remote_sdp = remote_sdp_opt.ok_or_else(|| {
            SipError::InvalidSdp("inbound INVITE lacked SDP offer for early media".to_string())
        })?;
        let local_candidates = match self.calls.get(call_id) {
            Some(c) if !c.local_crypto.is_empty() => c.local_crypto.clone(),
            _ => self.generate_sdes_candidates(call_id),
        };
        let (mut answer_sdp, negotiated, negotiated_srtp) = negotiate_offer_answer_with_srtp(
            &remote_sdp,
            &self.config.supported_codecs,
            &self.config.local_host,
            local_rtp_port,
            srtp_mode,
            &local_candidates,
        )?;
        answer_sdp.origin_username = self.config.username.clone();
        answer_sdp.session_id = sdp_sid;
        answer_sdp.session_version = "1".to_string();
        answer_sdp.direction = constrain_answer_direction(remote_sdp.direction, local_hold);
        let remote_hold = is_remote_hold(remote_sdp.direction);

        if let Some(call) = self.calls.get_mut(call_id) {
            call.local_rtp_port = local_rtp_port;
            call.local_sdp = Some(answer_sdp.clone());
            if !answer_sdp.crypto.is_empty() {
                call.local_crypto = answer_sdp.crypto.clone();
            }
            call.negotiated_srtp = negotiated_srtp;
            call.remote_hold = remote_hold;
            call.negotiated_codecs = negotiated;
            call.state = CallState::Ringing;
        }

        let reason = match status_code {
            180 => "Ringing",
            183 => "Session Progress",
            _ => "Provisional",
        };
        if reliable || peer_requires_100rel {
            let _ =
                self.ring_reliable(call_id, status_code, reason, Some(answer_sdp.clone()), now)?;
            return Ok(answer_sdp);
        }

        let mut resp = req
            .create_response(status_code, reason)?
            .with_body("application/sdp", answer_sdp.to_string().into_bytes());
        let mut to = resp.to()?;
        to.tag = Some(local_tag);
        resp.headers.set("To", to.to_string());
        resp.headers.set(
            "Contact",
            NameAddr::new(self.config.contact_uri()).to_string(),
        );
        resp.headers
            .set("Allow", self.config.allow_methods_header());
        resp.headers.set("Supported", SUPPORTED_EXTENSIONS);

        let tx_events = self.transactions.send_server_response(&tx_id, resp, now)?;
        self.process_transaction_events(tx_events, now);
        Ok(answer_sdp)
    }

    /// Answers an inbound call (`200 OK` with negotiated SDP) and starts 2xx ACK retransmission timer.
    pub fn answer(
        &mut self,
        call_id: &str,
        local_rtp_port: u16,
        now: Instant,
    ) -> Result<(), SipError> {
        let (tx_id, req, remote_sdp_opt, local_tag, sdp_sid, local_hold, existing_port) = {
            let call = self
                .calls
                .get(call_id)
                .ok_or_else(|| SipError::TransactionError(format!("unknown call {call_id}")))?;
            if call.direction != CallDirection::Inbound
                || !matches!(call.state, CallState::Incoming | CallState::Ringing)
            {
                return Err(SipError::TransactionError(format!(
                    "cannot answer call {call_id} in state {:?}",
                    call.state
                )));
            }
            let tx_id = call.inbound_invite_tx.clone().ok_or_else(|| {
                SipError::TransactionError("missing inbound INVITE tx".to_string())
            })?;
            let req = call.inbound_invite_req.clone().ok_or_else(|| {
                SipError::TransactionError("missing inbound INVITE req".to_string())
            })?;
            (
                tx_id,
                req,
                call.remote_sdp.clone(),
                call.local_tag.clone(),
                call.sdp_session_id.clone(),
                call.local_hold,
                call.local_rtp_port,
            )
        };
        let effective_rtp_port = if local_rtp_port == 0 && existing_port != 0 {
            existing_port
        } else {
            local_rtp_port
        };

        let Some(remote_sdp) = remote_sdp_opt else {
            if !req.body.is_empty() || effective_rtp_port == 0 {
                self.reject_inbound_invite_488(call_id, &tx_id, &req, &local_tag, now);
                return Err(SipError::InvalidSdp(
                    "inbound INVITE lacked usable SDP offer".to_string(),
                ));
            }
            // RFC 3261 §13.2.1: delayed SDP offer — return local offer in 200 OK and await answer in ACK.
            let srtp_mode = match self.config.effective_srtp_mode() {
                Ok(mode) => mode,
                Err(err) => {
                    self.reject_inbound_invite_488(call_id, &tx_id, &req, &local_tag, now);
                    return Err(err);
                }
            };
            let local_candidates = match self.calls.get(call_id) {
                Some(c) if !c.local_crypto.is_empty() => c.local_crypto.clone(),
                _ if matches!(srtp_mode, SrtpMode::SdesOptional | SrtpMode::SdesRequired) => {
                    self.generate_sdes_candidates(call_id)
                }
                _ => Vec::new(),
            };
            let dir = if local_hold {
                Direction::SendOnly
            } else {
                Direction::SendRecv
            };
            let offer_sdp = self.build_local_offer_sdp(
                srtp_mode,
                &sdp_sid,
                1,
                &self.config.local_host,
                effective_rtp_port,
                dir,
                self.config.supported_codecs.clone(),
                &local_candidates,
            );

            let mut resp = req
                .create_response(200, "OK")?
                .with_body("application/sdp", offer_sdp.to_string().into_bytes());
            let mut to = resp.to()?;
            to.tag = Some(local_tag);
            resp.headers.set("To", to.to_string());
            resp.headers.set(
                "Contact",
                NameAddr::new(self.config.contact_uri()).to_string(),
            );
            resp.headers
                .set("Allow", self.config.allow_methods_header());
            resp.headers.set("Supported", SUPPORTED_EXTENSIONS);
            self.apply_uas_session_timer_to_response(call_id, &req, &mut resp, now);

            let tx_events = self
                .transactions
                .send_server_response(&tx_id, resp.clone(), now)?;
            self.process_transaction_events(tx_events, now);

            let t1 = self
                .config
                .timers
                .t1
                .clamp(Duration::from_millis(1), Duration::from_secs(60));
            if let Some(call) = self.calls.get_mut(call_id) {
                call.state = CallState::Established;
                call.local_rtp_port = effective_rtp_port;
                call.local_sdp = Some(offer_sdp.clone());
                if !offer_sdp.crypto.is_empty() {
                    call.local_crypto = offer_sdp.crypto;
                }
                call.inbound_invite_tx = None;
                call.inbound_invite_req = None;
                call.pending_reliable_1xx = None;
                call.awaiting_ack_sdp = Some(PendingAckSdpKind::InitialInvite);
                call.awaiting_ack = Some(Pending2xxAck {
                    response: resp,
                    next_send_at: now + t1,
                    interval: t1,
                    deadline: now + t1.saturating_mul(64),
                });
            }
            return Ok(());
        };

        let srtp_mode = match self.config.effective_srtp_mode() {
            Ok(mode) => mode,
            Err(err) => {
                self.reject_inbound_invite_488(call_id, &tx_id, &req, &local_tag, now);
                return Err(err);
            }
        };
        let local_candidates = match self.calls.get(call_id) {
            Some(c) if !c.local_crypto.is_empty() => c.local_crypto.clone(),
            _ => self.generate_sdes_candidates(call_id),
        };
        let (mut answer_sdp, negotiated, negotiated_srtp) = match negotiate_offer_answer_with_srtp(
            &remote_sdp,
            &self.config.supported_codecs,
            &self.config.local_host,
            effective_rtp_port,
            srtp_mode,
            &local_candidates,
        ) {
            Ok(triple) => triple,
            Err(err) => {
                self.reject_inbound_invite_488(call_id, &tx_id, &req, &local_tag, now);
                return Err(err);
            }
        };
        answer_sdp.origin_username = self.config.username.clone();
        answer_sdp.session_id = sdp_sid;
        answer_sdp.session_version = "1".to_string();
        answer_sdp.direction = constrain_answer_direction(remote_sdp.direction, local_hold);
        let remote_hold = is_remote_hold(remote_sdp.direction);

        // Note: `SipRequest::create_response` already copies all `Record-Route` headers per RFC 3261 §12.1.1.
        let mut resp = req
            .create_response(200, "OK")?
            .with_body("application/sdp", answer_sdp.to_string().into_bytes());

        let mut to = resp.to()?;
        to.tag = Some(local_tag);
        resp.headers.set("To", to.to_string());
        resp.headers.set(
            "Contact",
            NameAddr::new(self.config.contact_uri()).to_string(),
        );
        resp.headers
            .set("Allow", self.config.allow_methods_header());
        resp.headers.set("Supported", SUPPORTED_EXTENSIONS);
        self.apply_uas_session_timer_to_response(call_id, &req, &mut resp, now);

        let tx_events = self
            .transactions
            .send_server_response(&tx_id, resp.clone(), now)?;
        self.process_transaction_events(tx_events, now);

        let t1 = self.config.timers.t1.max(Duration::from_millis(1));
        if let Some(call) = self.calls.get_mut(call_id) {
            call.state = CallState::Established;
            call.local_rtp_port = effective_rtp_port;
            call.local_sdp = Some(answer_sdp.clone());
            call.remote_sdp = Some(remote_sdp.clone());
            if !answer_sdp.crypto.is_empty() {
                call.local_crypto = answer_sdp.crypto.clone();
            }
            call.negotiated_srtp = negotiated_srtp;
            call.remote_hold = remote_hold;
            call.negotiated_codecs = negotiated.clone();
            call.inbound_invite_tx = None;
            call.inbound_invite_req = None;
            call.pending_reliable_1xx = None;
            call.awaiting_ack_sdp = None;
            call.awaiting_ack = Some(Pending2xxAck {
                response: resp,
                next_send_at: now + t1,
                interval: t1,
                deadline: now + t1.min(Duration::from_secs(60)).saturating_mul(64),
            });
        }

        self.pending_events.push_back(UaEvent::CallEstablished {
            call_id: call_id.to_string(),
            local_sdp: answer_sdp,
            remote_sdp,
            negotiated_codecs: negotiated,
        });
        if remote_hold {
            self.pending_events.push_back(UaEvent::CallHoldChanged {
                call_id: call_id.to_string(),
                local_hold,
                remote_hold,
            });
        }
        Ok(())
    }

    /// Rejects, cancels, or terminates an active call (`486`, `CANCEL`, or `BYE`).
    pub fn hangup(&mut self, call_id: &str, now: Instant) -> Result<(), SipError> {
        self.hangup_with_reason(call_id, None, now)
    }

    /// Rejects, cancels, or terminates an active call while attaching an optional RFC 3326 `Reason` header.
    pub fn hangup_with_reason(
        &mut self,
        call_id: &str,
        reason: Option<ReasonHeader>,
        now: Instant,
    ) -> Result<(), SipError> {
        let (direction, state, inbound_tx, inbound_req, local_tag) = {
            let call = self
                .calls
                .get(call_id)
                .ok_or_else(|| SipError::TransactionError(format!("unknown call {call_id}")))?;
            (
                call.direction,
                call.state,
                call.inbound_invite_tx.clone(),
                call.inbound_invite_req.clone(),
                call.local_tag.clone(),
            )
        };

        match (direction, state) {
            (CallDirection::Outbound, CallState::Calling) => {
                // RFC 3261 §9.1: CANCEL MUST NOT be sent until ANY 1xx provisional arrives
                // (including `100 Trying`, which keeps CallState in `Calling`).
                let already_got_1xx = self
                    .calls
                    .get(call_id)
                    .is_some_and(|c| c.received_provisional);
                if already_got_1xx {
                    self.send_cancel_for_call_with_reason(call_id, reason, now)?;
                } else if let Some(call) = self.calls.get_mut(call_id) {
                    call.pending_cancel = true;
                    call.pending_cancel_reason = reason;
                    call.state = CallState::Cancelling;
                }
                Ok(())
            }
            (CallDirection::Outbound, CallState::Ringing) => {
                self.send_cancel_for_call_with_reason(call_id, reason, now)?;
                Ok(())
            }
            (CallDirection::Inbound, CallState::Incoming | CallState::Ringing) => {
                if let Some(call) = self.calls.get_mut(call_id) {
                    call.pending_reliable_1xx = None;
                }
                if let (Some(tx_id), Some(req)) = (inbound_tx, inbound_req) {
                    let mut resp = req.create_response(486, "Busy Here")?;
                    let mut to = resp.to()?;
                    to.tag = Some(local_tag);
                    resp.headers.set("To", to.to_string());
                    if let Some(r) = &reason {
                        resp.headers.set("Reason", r.to_string());
                    }
                    let tx_events = self.transactions.send_server_response(&tx_id, resp, now)?;
                    self.process_transaction_events(tx_events, now);
                }
                self.terminate_call_with_reason(
                    call_id,
                    Some(486),
                    "Rejected locally".to_string(),
                    reason,
                );
                Ok(())
            }
            (_, CallState::Established | CallState::ReInviting) => {
                self.send_bye_for_call_with_reason(call_id, None, reason, now)?;
                Ok(())
            }
            (_, CallState::Cancelling | CallState::Terminating | CallState::Terminated) => Ok(()),
            (CallDirection::Outbound, CallState::Incoming)
            | (CallDirection::Inbound, CallState::Calling) => {
                Err(SipError::TransactionError(format!(
                    "invalid call state {:?} for direction {:?}",
                    state, direction
                )))
            }
        }
    }

    /// Places an established call on local hold via an in-dialog `re-INVITE` (`a=sendonly` or `a=inactive`).
    pub fn hold(&mut self, call_id: &str, now: Instant) -> Result<(), SipError> {
        let (local_ip, local_rtp_port, prev_local_hold, remote_hold, target_dir) = {
            let call = self
                .calls
                .get_mut(call_id)
                .ok_or_else(|| SipError::TransactionError(format!("unknown call {call_id}")))?;
            if call.state != CallState::Established {
                return Err(SipError::TransactionError(format!(
                    "cannot hold call {call_id} in state {:?}",
                    call.state
                )));
            }
            call.pending_glare_retry = None;
            call.glare_attempts = 0;
            let dir = if call.remote_hold {
                Direction::Inactive
            } else {
                Direction::SendOnly
            };
            (
                self.config.local_host.clone(),
                call.local_rtp_port,
                call.local_hold,
                call.remote_hold,
                dir,
            )
        };

        self.send_reinvite_with_direction(
            call_id,
            &local_ip,
            local_rtp_port,
            target_dir,
            Some(true),
            now,
        )?;
        if !prev_local_hold {
            self.pending_events.push_back(UaEvent::CallHoldChanged {
                call_id: call_id.to_string(),
                local_hold: true,
                remote_hold,
            });
        }
        Ok(())
    }

    /// Resumes an established call from local hold via an in-dialog `re-INVITE` (`a=sendrecv`).
    pub fn resume_call(&mut self, call_id: &str, now: Instant) -> Result<(), SipError> {
        let (local_ip, local_rtp_port, prev_local_hold, remote_hold) = {
            let call = self
                .calls
                .get_mut(call_id)
                .ok_or_else(|| SipError::TransactionError(format!("unknown call {call_id}")))?;
            if call.state != CallState::Established {
                return Err(SipError::TransactionError(format!(
                    "cannot resume call {call_id} in state {:?}",
                    call.state
                )));
            }
            call.pending_glare_retry = None;
            call.glare_attempts = 0;
            (
                self.config.local_host.clone(),
                call.local_rtp_port,
                call.local_hold,
                call.remote_hold,
            )
        };

        self.send_reinvite_with_direction(
            call_id,
            &local_ip,
            local_rtp_port,
            Direction::SendRecv,
            Some(false),
            now,
        )?;
        if prev_local_hold {
            self.pending_events.push_back(UaEvent::CallHoldChanged {
                call_id: call_id.to_string(),
                local_hold: false,
                remote_hold,
            });
        }
        Ok(())
    }

    /// Initiates an in-dialog `re-INVITE` updating local IP/port and incrementing SDP `o=` version.
    pub fn reinvite(
        &mut self,
        call_id: &str,
        new_local_ip: &str,
        new_local_rtp_port: u16,
        now: Instant,
    ) -> Result<(), SipError> {
        let dir = match self.calls.get_mut(call_id) {
            Some(c) => {
                c.pending_glare_retry = None;
                c.glare_attempts = 0;
                if c.local_hold && c.remote_hold {
                    Direction::Inactive
                } else if c.local_hold {
                    Direction::SendOnly
                } else {
                    Direction::SendRecv
                }
            }
            None => Direction::SendRecv,
        };
        self.send_reinvite_with_direction(call_id, new_local_ip, new_local_rtp_port, dir, None, now)
    }

    fn send_reinvite_with_direction(
        &mut self,
        call_id: &str,
        new_local_ip: &str,
        new_local_rtp_port: u16,
        direction: Direction,
        new_local_hold: Option<bool>,
        now: Instant,
    ) -> Result<(), SipError> {
        let srtp_mode = self.config.effective_srtp_mode()?;
        let branch = self.next_branch();
        if self
            .calls
            .get(call_id)
            .is_some_and(|c| c.local_crypto.is_empty())
            && matches!(srtp_mode, SrtpMode::SdesOptional | SrtpMode::SdesRequired)
        {
            let cands = self.generate_sdes_candidates(call_id);
            if let Some(c) = self.calls.get_mut(call_id) {
                c.local_crypto = cands;
            }
        }
        let (sdp_sid, sdp_version, codecs, local_crypto) = {
            let call = self
                .calls
                .get_mut(call_id)
                .ok_or_else(|| SipError::TransactionError(format!("unknown call {call_id}")))?;
            if call.state != CallState::Established {
                return Err(SipError::TransactionError(format!(
                    "cannot send re-INVITE for call {call_id} in state {:?}",
                    call.state
                )));
            }
            call.pending_reinvite_rollback = Some(PendingReInviteRollback {
                prev_local_sdp: call.local_sdp.clone(),
                prev_sdp_version: call.sdp_version,
                prev_local_hold: call.local_hold,
                prev_local_rtp_port: call.local_rtp_port,
            });
            if let Some(lh) = new_local_hold {
                call.local_hold = lh;
            }
            call.local_cseq += 1;
            call.local_rtp_port = new_local_rtp_port;
            call.sdp_version += 1;
            call.state = CallState::ReInviting;
            call.invite_auth.reset();

            let codecs = if call.negotiated_codecs.is_empty() {
                self.config.supported_codecs.clone()
            } else {
                call.negotiated_codecs.clone()
            };
            (
                call.sdp_session_id.clone(),
                call.sdp_version,
                codecs,
                call.local_crypto.clone(),
            )
        };
        let new_sdp = self.build_local_offer_sdp(
            srtp_mode,
            &sdp_sid,
            sdp_version,
            new_local_ip,
            new_local_rtp_port,
            direction,
            codecs,
            &local_crypto,
        );
        let req = {
            let call = self
                .calls
                .get_mut(call_id)
                .ok_or_else(|| SipError::TransactionError(format!("unknown call {call_id}")))?;
            call.local_sdp = Some(new_sdp.clone());
            Self::build_in_dialog_invite(&self.config, call, &branch, &new_sdp)
        };

        let tx_id = match self.transactions.start_client_transaction(req.clone(), now) {
            Ok(id) => id,
            Err(err) => {
                if let Some(call) = self.calls.get_mut(call_id) {
                    call.state = CallState::Established;
                    if let Some(rb) = call.pending_reinvite_rollback.take() {
                        call.local_sdp = rb.prev_local_sdp;
                        call.sdp_version = rb.prev_sdp_version;
                        call.local_hold = rb.prev_local_hold;
                        call.local_rtp_port = rb.prev_local_rtp_port;
                    }
                }
                return Err(err);
            }
        };
        if let Some(call) = self.calls.get_mut(call_id) {
            call.active_invite_tx = Some(tx_id.clone());
            call.active_invite_req = Some(req);
            call.local_sdp = Some(new_sdp);
        }
        self.tx_to_call
            .insert(tx_id, (call_id.to_string(), CallTxKind::ReInvite));
        Ok(())
    }

    /// Sends an RFC 3311 `UPDATE` request with a fresh SDP offer on an early or established dialog.
    pub fn send_update(
        &mut self,
        call_id: &str,
        new_local_ip: Option<&str>,
        new_local_rtp_port: Option<u16>,
        now: Instant,
    ) -> Result<(), SipError> {
        let srtp_mode = self.config.effective_srtp_mode()?;
        let branch = self.next_branch();
        {
            let call = self
                .calls
                .get(call_id)
                .ok_or_else(|| SipError::TransactionError(format!("unknown call {call_id}")))?;
            if !matches!(
                call.state,
                CallState::Incoming | CallState::Ringing | CallState::Established
            ) || call.remote_tag.is_none()
            {
                return Err(SipError::TransactionError(format!(
                    "cannot send UPDATE for call {call_id} in state {:?}",
                    call.state
                )));
            }
            let effective_port = new_local_rtp_port.unwrap_or(call.local_rtp_port);
            if effective_port == 0 {
                return Err(SipError::TransactionError(format!(
                    "cannot send SDP UPDATE for call {call_id} with local RTP port 0"
                )));
            }
        }
        if self
            .calls
            .get(call_id)
            .is_some_and(|c| c.local_crypto.is_empty())
            && matches!(srtp_mode, SrtpMode::SdesOptional | SrtpMode::SdesRequired)
        {
            let cands = self.generate_sdes_candidates(call_id);
            if let Some(c) = self.calls.get_mut(call_id) {
                c.local_crypto = cands;
            }
        }
        let (sdp_sid, sdp_version, ip, port, dir, codecs, local_crypto) = {
            let call = self
                .calls
                .get_mut(call_id)
                .ok_or_else(|| SipError::TransactionError(format!("unknown call {call_id}")))?;
            call.local_cseq += 1;
            call.update_auth.reset();
            if let Some(p) = new_local_rtp_port {
                call.local_rtp_port = p;
            }
            call.sdp_version += 1;

            let ip = new_local_ip.unwrap_or(&self.config.local_host).to_string();
            let port = call.local_rtp_port;
            let codecs = if call.negotiated_codecs.is_empty() {
                self.config.supported_codecs.clone()
            } else {
                call.negotiated_codecs.clone()
            };
            let dir = if call.local_hold && call.remote_hold {
                Direction::Inactive
            } else if call.local_hold {
                Direction::SendOnly
            } else {
                Direction::SendRecv
            };
            (
                call.sdp_session_id.clone(),
                call.sdp_version,
                ip,
                port,
                dir,
                codecs,
                call.local_crypto.clone(),
            )
        };
        let sdp = self.build_local_offer_sdp(
            srtp_mode,
            &sdp_sid,
            sdp_version,
            &ip,
            port,
            dir,
            codecs,
            &local_crypto,
        );
        let req = {
            let call = self
                .calls
                .get_mut(call_id)
                .ok_or_else(|| SipError::TransactionError(format!("unknown call {call_id}")))?;
            call.local_sdp = Some(sdp.clone());
            Self::build_in_dialog_update(&self.config, call, &branch, Some(&sdp))
        };

        let tx_id = self
            .transactions
            .start_client_transaction(req.clone(), now)?;
        if let Some(call) = self.calls.get_mut(call_id) {
            call.active_update_tx = Some(tx_id.clone());
            call.active_update_req = Some(req);
        }
        self.tx_to_call
            .insert(tx_id, (call_id.to_string(), CallTxKind::Update));
        Ok(())
    }

    fn send_session_refresh_update(&mut self, call_id: &str, now: Instant) -> Result<(), SipError> {
        let branch = self.next_branch();
        let req = {
            let call = self
                .calls
                .get_mut(call_id)
                .ok_or_else(|| SipError::TransactionError(format!("unknown call {call_id}")))?;
            if call.state != CallState::Established || call.remote_tag.is_none() {
                return Err(SipError::TransactionError(format!(
                    "cannot send refresh UPDATE for call {call_id} in state {:?}",
                    call.state
                )));
            }
            call.local_cseq += 1;
            call.update_auth.reset();
            Self::build_in_dialog_update(&self.config, call, &branch, None)
        };

        let tx_id = self
            .transactions
            .start_client_transaction(req.clone(), now)?;
        if let Some(call) = self.calls.get_mut(call_id) {
            call.active_update_tx = Some(tx_id.clone());
            call.active_update_req = Some(req);
        }
        self.tx_to_call
            .insert(tx_id, (call_id.to_string(), CallTxKind::Update));
        Ok(())
    }

    /// Initiates a blind call transfer (`REFER` per RFC 3515) on an active dialog.
    pub fn refer(
        &mut self,
        call_id: &str,
        target_uri: SipUri,
        now: Instant,
    ) -> Result<(), SipError> {
        self.send_refer_with_auth(call_id, target_uri, None, now)
    }

    fn send_refer_with_auth(
        &mut self,
        call_id: &str,
        target_uri: SipUri,
        auth_retry: Option<(u16, String)>,
        now: Instant,
    ) -> Result<(), SipError> {
        let branch = self.next_branch();
        let req = {
            let call = self
                .calls
                .get_mut(call_id)
                .ok_or_else(|| SipError::TransactionError(format!("unknown call {call_id}")))?;
            if !matches!(call.state, CallState::Established | CallState::ReInviting)
                || call.remote_tag.is_none()
            {
                return Err(SipError::TransactionError(format!(
                    "cannot send REFER for call {call_id} in state {:?}",
                    call.state
                )));
            }
            call.local_cseq += 1;
            match auth_retry {
                Some((code, hdr_val)) => call.refer_auth.record_retry(code, hdr_val),
                None => call.refer_auth.reset(),
            }
            call.active_refer_uri = Some(target_uri.clone());

            let mut req = SipRequest::new(Method::Refer, call.remote_target.clone());
            req.headers.add(
                "Via",
                Via::new(
                    self.config.transport.via_proto(),
                    format!("{}:{}", self.config.local_host, self.config.local_sip_port),
                    branch,
                )
                .to_string(),
            );
            for route in &call.route_set {
                req.headers
                    .add("Route", NameAddr::new(route.clone()).to_string());
            }
            req.headers.set(
                "From",
                call.local_name_addr(self.config.display_name.as_deref())
                    .to_string(),
            );
            req.headers.set("To", call.remote_name_addr().to_string());
            req.headers.set("Call-ID", call.call_id.clone());
            req.headers.set(
                "CSeq",
                CSeq::new(call.local_cseq, Method::Refer).to_string(),
            );
            req.headers.set("Max-Forwards", "70");
            req.headers.set(
                "Contact",
                NameAddr::new(self.config.contact_uri()).to_string(),
            );
            req.headers
                .set("Refer-To", NameAddr::new(target_uri).to_string());
            req.headers.set(
                "Referred-By",
                NameAddr::new(self.config.aor_uri()).to_string(),
            );
            call.refer_auth.apply(&mut req.headers);
            req
        };

        let tx_id = self.transactions.start_client_transaction(req, now)?;
        self.tx_to_call
            .insert(tx_id, (call_id.to_string(), CallTxKind::Refer));
        Ok(())
    }

    /// Initiates an attended call transfer (`REFER` with `?Replaces=...` per RFC 3515 & RFC 3891) bridging `call_id` to `target_call_id`.
    pub fn attended_transfer(
        &mut self,
        call_id: &str,
        target_call_id: &str,
        now: Instant,
    ) -> Result<(), SipError> {
        if call_id == target_call_id {
            return Err(SipError::TransactionError(
                "cannot attended-transfer a call onto itself".to_string(),
            ));
        }
        let target_uri = {
            let target_call = self.calls.get(target_call_id).ok_or_else(|| {
                SipError::TransactionError(format!("unknown target call {target_call_id}"))
            })?;
            let remote_tag = target_call.remote_tag.clone().ok_or_else(|| {
                SipError::TransactionError(format!(
                    "target call {target_call_id} lacks remote dialog tag"
                ))
            })?;
            let replaces = ReplacesHeader::new(
                target_call.call_id.clone(),
                remote_tag,
                target_call.local_tag.clone(),
            );
            let mut uri = target_call.remote_uri.clone();
            uri.headers
                .retain(|(k, _)| !k.eq_ignore_ascii_case("replaces"));
            uri.headers
                .push(("Replaces".to_string(), replaces.to_uri_escaped()));
            uri
        };
        self.refer(call_id, target_uri, now)
    }

    /// Sends an in-dialog RFC 3515 `NOTIFY` (`Event: refer`, `message/sipfrag`) reporting transfer progress to the transferor.
    pub fn notify_refer_status(
        &mut self,
        call_id: &str,
        status_code: u16,
        reason: &str,
        terminated: bool,
        now: Instant,
    ) -> Result<(), SipError> {
        let branch = self.next_branch();
        let req = {
            let call = self
                .calls
                .get_mut(call_id)
                .ok_or_else(|| SipError::TransactionError(format!("unknown call {call_id}")))?;
            if call.remote_tag.is_none() {
                return Err(SipError::TransactionError(format!(
                    "cannot send NOTIFY for call {call_id} without remote tag"
                )));
            }
            call.local_cseq += 1;

            let sipfrag = format!("SIP/2.0 {status_code} {reason}\r\n");
            let mut req = SipRequest::new(Method::Notify, call.remote_target.clone())
                .with_body("message/sipfrag;version=2.0", sipfrag.into_bytes());
            req.headers.add(
                "Via",
                Via::new(
                    self.config.transport.via_proto(),
                    format!("{}:{}", self.config.local_host, self.config.local_sip_port),
                    branch,
                )
                .to_string(),
            );
            for route in &call.route_set {
                req.headers
                    .add("Route", NameAddr::new(route.clone()).to_string());
            }
            req.headers.set(
                "From",
                call.local_name_addr(self.config.display_name.as_deref())
                    .to_string(),
            );
            req.headers.set("To", call.remote_name_addr().to_string());
            req.headers.set("Call-ID", call.call_id.clone());
            req.headers.set(
                "CSeq",
                CSeq::new(call.local_cseq, Method::Notify).to_string(),
            );
            req.headers.set("Max-Forwards", "70");
            req.headers.set("Event", "refer");
            let sub_state = if terminated {
                "terminated;reason=noresource"
            } else {
                "active;expires=60"
            };
            req.headers.set("Subscription-State", sub_state);
            req.headers.set(
                "Contact",
                NameAddr::new(self.config.contact_uri()).to_string(),
            );
            req
        };

        let tx_id = self.transactions.start_client_transaction(req, now)?;
        self.tx_to_call
            .insert(tx_id, (call_id.to_string(), CallTxKind::Notify));
        Ok(())
    }

    /// Sends a legacy RFC 2976 SIP `INFO` DTMF (`application/dtmf-relay`) digit on an early or established dialog.
    pub fn send_info_dtmf(
        &mut self,
        call_id: &str,
        digit: char,
        duration_ms: u32,
        now: Instant,
    ) -> Result<(), SipError> {
        let normalized = normalize_dtmf_char(digit).ok_or_else(|| {
            SipError::TransactionError(format!("unsupported SIP INFO DTMF digit '{digit}'"))
        })?;
        let clamped_dur = duration_ms.clamp(40, 5_000);
        if let Some(call) = self.calls.get_mut(call_id) {
            call.info_auth.reset();
            call.active_info_payload = Some((normalized, clamped_dur));
        }
        self.send_info_dtmf_with_auth(call_id, normalized, clamped_dur, None, now)
    }

    fn send_info_dtmf_with_auth(
        &mut self,
        call_id: &str,
        digit: char,
        duration_ms: u32,
        auth_retry: Option<(u16, String)>,
        now: Instant,
    ) -> Result<(), SipError> {
        let branch = self.next_branch();
        let req = {
            let call = self
                .calls
                .get_mut(call_id)
                .ok_or_else(|| SipError::TransactionError(format!("unknown call {call_id}")))?;
            if !matches!(
                call.state,
                CallState::Ringing | CallState::Established | CallState::ReInviting
            ) || call.remote_tag.is_none()
            {
                return Err(SipError::TransactionError(format!(
                    "cannot send SIP INFO DTMF for call {call_id} in state {:?}",
                    call.state
                )));
            }
            call.local_cseq += 1;
            match auth_retry {
                Some((code, hdr_val)) => call.info_auth.record_retry(code, hdr_val),
                None => call.info_auth.reset(),
            }
            call.active_info_payload = Some((digit, duration_ms));

            let body = format!("Signal={digit}\r\nDuration={duration_ms}\r\n");
            let mut req = SipRequest::new(Method::Info, call.remote_target.clone())
                .with_body("application/dtmf-relay", body.into_bytes());
            req.headers.add(
                "Via",
                Via::new(
                    self.config.transport.via_proto(),
                    format!("{}:{}", self.config.local_host, self.config.local_sip_port),
                    branch,
                )
                .to_string(),
            );
            for route in &call.route_set {
                req.headers
                    .add("Route", NameAddr::new(route.clone()).to_string());
            }
            req.headers.set(
                "From",
                call.local_name_addr(self.config.display_name.as_deref())
                    .to_string(),
            );
            req.headers.set("To", call.remote_name_addr().to_string());
            req.headers.set("Call-ID", call.call_id.clone());
            req.headers
                .set("CSeq", CSeq::new(call.local_cseq, Method::Info).to_string());
            req.headers.set("Max-Forwards", "70");
            req.headers.set(
                "Contact",
                NameAddr::new(self.config.contact_uri()).to_string(),
            );
            req.headers
                .set("User-Agent", self.config.effective_user_agent());
            call.info_auth.apply(&mut req.headers);
            req
        };

        let tx_id = self.transactions.start_client_transaction(req, now)?;
        self.tx_to_call
            .insert(tx_id, (call_id.to_string(), CallTxKind::Info));
        Ok(())
    }

    /// Handles a mobile/desktop network handover (`Wi-Fi <-> LTE`) across registration and active calls.
    pub fn notify_network_changed(
        &mut self,
        new_local_ip: impl Into<String>,
        new_local_sip_port: u16,
        now: Instant,
    ) -> Result<(), SipError> {
        self.notify_network_changed_with_rtp_ports(
            new_local_ip,
            new_local_sip_port,
            &HashMap::new(),
            now,
        )
    }

    /// Handles a network handover while allowing callers to supply rebound per-call local RTP ports for `re-INVITE` SDP offers.
    pub fn notify_network_changed_with_rtp_ports(
        &mut self,
        new_local_ip: impl Into<String>,
        new_local_sip_port: u16,
        rebound_rtp_ports: &HashMap<String, u16>,
        now: Instant,
    ) -> Result<(), SipError> {
        let new_ip = new_local_ip.into();
        self.config.local_host = new_ip.clone();
        self.config.local_sip_port = new_local_sip_port;

        let mwi_cid = self.next_call_id();
        let mwi_tag = self.next_tag();
        self.mwi_session.reset_dialog(mwi_cid, mwi_tag);
        self.reset_all_blf_dialogs(false);

        if matches!(
            self.reg_state,
            RegistrationState::Registered { .. } | RegistrationState::Registering
        ) {
            self.register(now)?;
        }

        let mut ringing_updates = Vec::new();
        for (call_id, &new_port) in rebound_rtp_ports {
            if let Some(call) = self.calls.get_mut(call_id) {
                if call.state != CallState::Established {
                    call.local_rtp_port = new_port;
                    if call.state == CallState::Ringing
                        && call.remote_tag.is_some()
                        && call.active_update_tx.is_none()
                    {
                        ringing_updates.push((call_id.clone(), new_port));
                    }
                }
            }
        }
        for (call_id, rtp_port) in ringing_updates {
            let _ = self.send_update(&call_id, Some(&new_ip), Some(rtp_port), now);
        }

        let established_calls: Vec<(String, u16)> = self
            .calls
            .iter_mut()
            .filter(|(_, call)| call.state == CallState::Established)
            .map(|(id, call)| {
                call.pending_glare_retry = None;
                call.glare_attempts = 0;
                let port = rebound_rtp_ports
                    .get(id)
                    .copied()
                    .unwrap_or(call.local_rtp_port);
                (id.clone(), port)
            })
            .collect();

        for (call_id, rtp_port) in established_calls {
            self.reinvite(&call_id, &new_ip, rtp_port, now)?;
        }

        Ok(())
    }

    /// Parses and feeds a raw inbound SIP datagram into the User Agent.
    pub fn receive_datagram(&mut self, bytes: &[u8], now: Instant) -> Vec<UaEvent> {
        match SipMessage::parse(bytes) {
            Ok(msg) => self.receive_message(msg, now),
            Err(err) => {
                let mut events = self.drain_events();
                events.push(UaEvent::ProtocolWarning(err.to_string()));
                events
            }
        }
    }

    /// Feeds a parsed inbound [`SipMessage`] into the User Agent.
    pub fn receive_message(&mut self, msg: SipMessage, now: Instant) -> Vec<UaEvent> {
        let tx_events = self.transactions.receive_message(msg, now);
        self.process_transaction_events(tx_events, now);
        self.drain_events()
    }

    /// Returns the earliest deadline across transactions, registration refresh, UAS 2xx retransmits, and RFC 4028 Session Timers.
    pub fn poll_timeout(&self) -> Option<Instant> {
        let tx_dl = self.transactions.poll_timeout();
        let reg_dl = match &self.reg_state {
            RegistrationState::Registered { refresh_at, .. } => Some(*refresh_at),
            _ => None,
        };
        let mwi_dl = if matches!(self.reg_state, RegistrationState::Registered { .. })
            && self.mwi_session.active_tx.is_none()
            && !self.mwi_session.passive_unsolicited_latched
            && matches!(self.config.mwi_mode, MwiMode::Solicited | MwiMode::Auto)
        {
            self.mwi_session.subscribe_due_at
        } else {
            None
        };
        let blf_dl = if matches!(self.reg_state, RegistrationState::Registered { .. }) {
            self.blf_sessions
                .values()
                .filter(|s| !s.unsubscribing)
                .flat_map(|s| {
                    let d = (!s.dialog.halted_until_reregister && s.dialog.active_tx.is_none())
                        .then_some(s.dialog.subscribe_due_at)
                        .flatten();
                    let p = s.presence.as_ref().and_then(|pr| {
                        (!pr.halted_until_reregister && pr.active_tx.is_none())
                            .then_some(pr.subscribe_due_at)
                            .flatten()
                    });
                    [d, p]
                })
                .flatten()
                .min()
        } else {
            None
        };
        let ack_dl = self
            .calls
            .values()
            .filter_map(|c| c.awaiting_ack.as_ref().map(|a| a.next_send_at))
            .min();
        let se_refresh_dl = self
            .calls
            .values()
            .filter_map(|c| c.session_refresh_at)
            .min();
        let se_expire_dl = self
            .calls
            .values()
            .filter_map(|c| c.session_expire_at)
            .min();
        let cancel_dl = self.calls.values().filter_map(|c| c.cancel_deadline).min();
        let bye_dl = self.calls.values().filter_map(|c| c.bye_deadline).min();

        let rel1xx_dl = self
            .calls
            .values()
            .filter_map(|c| {
                c.pending_reliable_1xx
                    .as_ref()
                    .map(|p| p.next_send_at.min(p.deadline))
            })
            .min();
        let glare_dl = self
            .calls
            .values()
            .filter_map(|c| c.pending_glare_retry.as_ref().map(|g| g.due_at))
            .min();

        [
            tx_dl,
            reg_dl,
            mwi_dl,
            blf_dl,
            ack_dl,
            rel1xx_dl,
            glare_dl,
            se_refresh_dl,
            se_expire_dl,
            cancel_dl,
            bye_dl,
        ]
        .into_iter()
        .flatten()
        .min()
    }

    /// Advances transaction, registration, MWI subscription, UAS 2xx retransmission, and Session-Timer deadlines up to `now`.
    pub fn handle_timeout(&mut self, now: Instant) -> Vec<UaEvent> {
        let tx_events = self.transactions.handle_timeout(now);
        self.process_transaction_events(tx_events, now);

        if let RegistrationState::Registered { refresh_at, .. } = self.reg_state {
            if now >= refresh_at {
                if let Err(err) = self.register(now) {
                    self.set_registration_state(RegistrationState::Failed {
                        status_code: None,
                        reason: err.to_string(),
                    });
                }
            }
        }

        if matches!(self.reg_state, RegistrationState::Registered { .. })
            && self.mwi_session.active_tx.is_none()
            && !self.mwi_session.passive_unsolicited_latched
            && matches!(self.config.mwi_mode, MwiMode::Solicited | MwiMode::Auto)
        {
            if let Some(mwi_due) = self.mwi_session.subscribe_due_at {
                if now >= mwi_due {
                    self.mwi_session.subscribe_due_at = None;
                    self.mwi_session.interval_too_brief_retried = false;
                    let exp = self.config.mwi_expires_secs.max(MIN_MWI_EXPIRES_SECS);
                    if let Err(err) = self.start_mwi_subscribe(exp, AuthAction::Reset, now) {
                        self.pending_events
                            .push_back(UaEvent::ProtocolWarning(err.to_string()));
                    }
                }
            }
        }

        if matches!(self.reg_state, RegistrationState::Registered { .. }) {
            let due_blf: Vec<(String, BlfSubKind)> = self
                .blf_order
                .iter()
                .flat_map(|k| {
                    let mut items = Vec::new();
                    if let Some(s) = self.blf_sessions.get(k).filter(|s| !s.unsubscribing) {
                        if let Some(pres) = &s.presence {
                            if !pres.halted_until_reregister
                                && pres.active_tx.is_none()
                                && pres.subscribe_due_at.is_some_and(|dl| now >= dl)
                            {
                                items.push((k.clone(), BlfSubKind::Presence));
                            }
                        }
                        if !s.dialog.halted_until_reregister
                            && s.dialog.active_tx.is_none()
                            && s.dialog.subscribe_due_at.is_some_and(|dl| now >= dl)
                        {
                            items.push((k.clone(), BlfSubKind::Dialog));
                        }
                    }
                    items
                })
                .collect();
            for (key, kind) in due_blf {
                if let Some(leg) = self
                    .blf_sessions
                    .get_mut(&key)
                    .and_then(|s| s.leg_mut(kind))
                {
                    leg.subscribe_due_at = None;
                    leg.interval_too_brief_retried = false;
                }
                if let Err(err) = self.start_blf_subscribe(
                    &key,
                    kind,
                    DEFAULT_BLF_EXPIRES_SECS,
                    AuthAction::Reset,
                    now,
                ) {
                    self.pending_events
                        .push_back(UaEvent::ProtocolWarning(err.to_string()));
                }
            }
        }

        let due_acks: Vec<String> = self
            .calls
            .iter()
            .filter_map(|(id, call)| {
                call.awaiting_ack
                    .as_ref()
                    .filter(|a| now >= a.next_send_at)
                    .map(|_| id.clone())
            })
            .collect();

        let t2 = self.config.timers.t2;
        for call_id in due_acks {
            let mut timed_out = false;
            let mut resend_resp = None;

            if let Some(call) = self.calls.get_mut(&call_id) {
                if let Some(pending) = call.awaiting_ack.as_mut() {
                    if now >= pending.deadline {
                        timed_out = true;
                    } else {
                        resend_resp = Some(pending.response.clone());
                        pending.interval = (pending.interval * 2).min(t2);
                        pending.next_send_at = now + pending.interval;
                    }
                }
            }

            if timed_out {
                if let Some(call) = self.calls.get_mut(&call_id) {
                    call.awaiting_ack = None;
                }
                let reason_hdr = ReasonHeader::sip(408, "ACK Timeout");
                let _ = self.send_bye_for_call_with_reason(
                    &call_id,
                    None,
                    Some(reason_hdr.clone()),
                    now,
                );
                self.terminate_call_with_reason(
                    &call_id,
                    None,
                    "ACK timeout for 200 OK (RFC 3261 §13.3.1.4)".to_string(),
                    Some(reason_hdr),
                );
            } else if let Some(resp) = resend_resp {
                self.transactions.send_stateless_response(resp);
            }
        }

        // RFC 3262 §3: retransmit unacknowledged reliable 1xx responses at T1 doubling up to 64*T1,
        // or reject the INVITE with 504 Server Time-out if PRACK never arrives.
        let due_reliable_1xx: Vec<String> = self
            .calls
            .iter()
            .filter_map(|(id, call)| {
                call.pending_reliable_1xx
                    .as_ref()
                    .filter(|p| now >= p.next_send_at || now >= p.deadline)
                    .map(|_| id.clone())
            })
            .collect();
        for call_id in due_reliable_1xx {
            let mut timed_out = false;
            let mut resend_resp: Option<SipResponse> = None;
            let mut inv_tx_opt: Option<TransactionId> = None;

            if let Some(call) = self.calls.get_mut(&call_id) {
                if let Some(pending) = call.pending_reliable_1xx.as_mut() {
                    if now >= pending.deadline {
                        timed_out = true;
                    } else {
                        resend_resp = Some(pending.response.clone());
                        inv_tx_opt = call.inbound_invite_tx.clone();
                        pending.interval = pending.interval.saturating_mul(2);
                        pending.next_send_at = now + pending.interval;
                    }
                }
            }

            if timed_out {
                let (inv_tx, inv_req, ltag) = match self.calls.get_mut(&call_id) {
                    Some(call) => {
                        call.pending_reliable_1xx = None;
                        (
                            call.inbound_invite_tx.take(),
                            call.inbound_invite_req.take(),
                            call.local_tag.clone(),
                        )
                    }
                    None => (None, None, String::new()),
                };
                if let (Some(tx_id), Some(req)) = (inv_tx, inv_req) {
                    if let Ok(resp) = req.create_response(504, "Server Time-out") {
                        self.send_uas_response(&tx_id, resp, Some(&ltag), now);
                    }
                }
                let reason_hdr = ReasonHeader::sip(504, "Server Time-out");
                self.terminate_call_with_reason(
                    &call_id,
                    Some(504),
                    "100rel PRACK timeout (RFC 3262 §3)".to_string(),
                    Some(reason_hdr),
                );
            } else if let Some(resp) = resend_resp {
                if let Some(inv_tx) = inv_tx_opt {
                    if self
                        .transactions
                        .send_server_response(&inv_tx, resp.clone(), now)
                        .is_err()
                    {
                        self.transactions.send_stateless_response(resp);
                    }
                } else {
                    self.transactions.send_stateless_response(resp);
                }
            }
        }

        // RFC 3261 §14.1: retry outbound re-INVITE after 491 Request Pending backoff.
        let due_glare_retries: Vec<String> = self
            .calls
            .iter()
            .filter_map(|(id, call)| {
                if call.state == CallState::Established
                    && call.active_invite_tx.is_none()
                    && call.active_update_tx.is_none()
                    && call
                        .pending_glare_retry
                        .as_ref()
                        .is_some_and(|g| now >= g.due_at)
                {
                    Some(id.clone())
                } else {
                    None
                }
            })
            .collect();
        for call_id in due_glare_retries {
            let Some(retry) = self
                .calls
                .get_mut(&call_id)
                .and_then(|c| c.pending_glare_retry.take())
            else {
                continue;
            };
            let Some((dir, remote_hold)) = self.calls.get(&call_id).map(|c| {
                let d = if retry.desired_local_hold && c.remote_hold {
                    Direction::Inactive
                } else if retry.desired_local_hold {
                    Direction::SendOnly
                } else {
                    Direction::SendRecv
                };
                (d, c.remote_hold)
            }) else {
                continue;
            };
            if let Some(c) = self.calls.get_mut(&call_id) {
                c.glare_attempts = retry.attempts;
            }
            let prev_hold = self.calls.get(&call_id).is_some_and(|c| c.local_hold);
            if self
                .send_reinvite_with_direction(
                    &call_id,
                    &retry.ip,
                    retry.rtp_port,
                    dir,
                    Some(retry.desired_local_hold),
                    now,
                )
                .is_err()
                && prev_hold != retry.desired_local_hold
            {
                self.pending_events.push_back(UaEvent::CallHoldChanged {
                    call_id,
                    local_hold: prev_hold,
                    remote_hold,
                });
            }
        }

        // RFC 4028: check Session-Timer expiration and refresh deadlines.
        let expired_sessions: Vec<String> = self
            .calls
            .iter()
            .filter_map(|(id, call)| {
                call.session_expire_at
                    .filter(|exp| now >= *exp)
                    .map(|_| id.clone())
            })
            .collect();
        for call_id in expired_sessions {
            if let Some(call) = self.calls.get_mut(&call_id) {
                call.session_expire_at = None;
                call.session_refresh_at = None;
            }
            let reason_hdr = ReasonHeader::sip(408, "Session Timer Expired");
            let _ =
                self.send_bye_for_call_with_reason(&call_id, None, Some(reason_hdr.clone()), now);
            self.terminate_call_with_reason(
                &call_id,
                Some(408),
                "Session Timer Expired".to_string(),
                Some(reason_hdr),
            );
        }

        let due_refreshes: Vec<String> = self
            .calls
            .iter()
            .filter_map(|(id, call)| {
                if call.state == CallState::Established
                    && call.active_update_tx.is_none()
                    && call.session_refresh_at.is_some_and(|dl| now >= dl)
                {
                    Some(id.clone())
                } else {
                    None
                }
            })
            .collect();
        for call_id in due_refreshes {
            if let Some(call) = self.calls.get_mut(&call_id) {
                call.session_refresh_at = None;
            }
            if let Err(err) = self.send_session_refresh_update(&call_id, now) {
                self.pending_events
                    .push_back(UaEvent::ProtocolWarning(err.to_string()));
            }
        }

        let expired_cancels: Vec<(String, bool)> = self
            .calls
            .iter()
            .filter_map(|(id, call)| {
                if call.state == CallState::Cancelling
                    && call.cancel_deadline.is_some_and(|dl| now >= dl)
                {
                    Some((
                        id.clone(),
                        call.cancel_2xx_received && call.remote_tag.is_some(),
                    ))
                } else {
                    None
                }
            })
            .collect();
        let grace = self.cancel_grace_duration();
        for (call_id, escalate_to_bye) in expired_cancels {
            if escalate_to_bye {
                // UAS accepted CANCEL with 2xx yet never sent 487 (e.g. RFC 6026 race or dropped 487).
                // Evict the lingering Proceeding ICT and send a bounded best-effort in-dialog BYE.
                if let Some(call) = self.calls.get_mut(&call_id) {
                    if let Some(inv_tx) = call.active_invite_tx.take() {
                        self.transactions.abort_client_transaction(&inv_tx);
                    }
                    call.active_invite_req = None;
                    call.cancel_deadline = None;
                }
                let _ = self.send_bye_for_call(&call_id, None, now);
                if let Some(call) = self.calls.get_mut(&call_id) {
                    call.bye_deadline = Some(now + grace);
                }
            } else {
                let reason_hdr = ReasonHeader::sip(408, "Request Timeout");
                self.terminate_call_with_reason(
                    &call_id,
                    Some(408),
                    "CANCEL final response timeout".to_string(),
                    Some(reason_hdr),
                );
            }
        }

        let expired_byes: Vec<String> = self
            .calls
            .iter()
            .filter_map(|(id, call)| {
                if call.state == CallState::Terminating
                    && call.bye_deadline.is_some_and(|dl| now >= dl)
                {
                    Some(id.clone())
                } else {
                    None
                }
            })
            .collect();
        for call_id in expired_byes {
            self.terminate_call_with_reason(
                &call_id,
                Some(487),
                "Request Terminated".to_string(),
                None,
            );
        }

        self.drain_events()
    }

    /// Drains outbound SIP messages queued for UDP/TCP network transmission.
    pub fn poll_transmit(&mut self) -> Vec<Vec<u8>> {
        self.transactions.poll_transmit()
    }

    fn set_registration_state(&mut self, new_state: RegistrationState) {
        self.reg_state = new_state.clone();
        self.pending_events
            .push_back(UaEvent::RegistrationChanged(new_state));
    }

    fn next_seq(&mut self) -> u64 {
        let val = self.id_counter;
        self.id_counter = self.id_counter.saturating_add(1);
        val
    }

    fn seed_suffix(&self) -> String {
        let eff = effective_instance_seed(&self.config);
        format!("-{:08x}", (eff & 0xffff_ffff) as u32)
    }

    fn next_numeric_id(&mut self) -> String {
        let seq = self.next_seq();
        let eff = effective_instance_seed(&self.config);
        format!("{}{}{}", (eff % 1_000_000), self.config.local_sip_port, seq)
    }

    fn next_call_id(&mut self) -> String {
        let seq = self.next_seq();
        let suffix = self.seed_suffix();
        format!(
            "bm-{}{suffix}-{}@{}",
            self.config.local_sip_port, seq, self.config.local_host
        )
    }

    fn next_tag(&mut self) -> String {
        let seq = self.next_seq();
        let suffix = self.seed_suffix();
        format!("bm-tag-{}{suffix}-{}", self.config.local_sip_port, seq)
    }

    fn next_branch(&mut self) -> String {
        let seq = self.next_seq();
        let suffix = self.seed_suffix();
        format!("z9hG4bK-bm-{}{suffix}-{}", self.config.local_sip_port, seq)
    }

    fn next_cnonce(&mut self) -> String {
        let seq = self.next_seq();
        let eff = effective_instance_seed(&self.config);
        format!(
            "bmcnonce{:08x}{:04x}{:08x}",
            (eff & 0xffff_ffff) as u32,
            self.config.local_sip_port,
            seq
        )
    }

    fn reject_inbound_invite_488(
        &mut self,
        call_id: &str,
        tx_id: &TransactionId,
        req: &SipRequest,
        local_tag: &str,
        now: Instant,
    ) {
        if let Some(call) = self.calls.get_mut(call_id) {
            call.pending_reliable_1xx = None;
        }
        if let Ok(mut resp) = req.create_response(488, "Not Acceptable Here") {
            if let Ok(mut to) = resp.to() {
                to.tag = Some(local_tag.to_string());
                resp.headers.set("To", to.to_string());
            }
            if let Ok(events) = self.transactions.send_server_response(tx_id, resp, now) {
                self.process_transaction_events(events, now);
            }
        }
        self.terminate_call(call_id, Some(488), "Not Acceptable Here".to_string());
    }

    fn start_register_with_expires(
        &mut self,
        expires: u32,
        auth_action: AuthAction,
        now: Instant,
    ) -> Result<(), SipError> {
        self.reg_session.cseq += 1;
        match auth_action {
            AuthAction::Reset => self.reg_session.auth.reset(),
            AuthAction::Keep => {}
            AuthAction::Retry(status_code, hdr_val) => {
                self.reg_session.auth.record_retry(status_code, hdr_val);
            }
        }
        self.reg_session.pending_expires = expires;

        if let Some(old_tx) = self.reg_session.active_tx.take() {
            let _ = old_tx;
        }

        let branch = self.next_branch();
        let aor = self.config.aor_uri();
        let contact = NameAddr::new(self.config.contact_uri()).to_string();

        let mut req = SipRequest::new(Method::Register, self.config.registrar_uri.clone());
        req.headers.add(
            "Via",
            Via::new(
                self.config.transport.via_proto(),
                format!("{}:{}", self.config.local_host, self.config.local_sip_port),
                branch,
            )
            .to_string(),
        );
        req.headers.set(
            "From",
            self.config
                .local_from_name_addr()
                .with_tag(self.reg_session.local_tag.clone())
                .to_string(),
        );
        req.headers.set("To", NameAddr::new(aor).to_string());
        req.headers.set("Call-ID", self.reg_session.call_id.clone());
        req.headers.set(
            "CSeq",
            CSeq::new(self.reg_session.cseq, Method::Register).to_string(),
        );
        req.headers.set("Max-Forwards", "70");
        req.headers.set("Contact", contact);
        req.headers.set("Expires", expires.to_string());
        req.headers.set("Allow", self.config.allow_methods_header());
        req.headers.set("Allow-Events", self.allow_events_header());
        req.headers.set("Supported", SUPPORTED_EXTENSIONS);
        req.headers
            .set("User-Agent", self.config.effective_user_agent());
        self.reg_session.auth.apply(&mut req.headers);

        let tx_id = self.transactions.start_client_transaction(req, now)?;
        self.reg_session.active_tx = Some(tx_id);
        Ok(())
    }

    fn mwi_target_uri(&self) -> SipUri {
        self.config
            .mwi_target_uri
            .clone()
            .unwrap_or_else(|| self.config.aor_uri())
    }

    fn start_mwi_subscribe(
        &mut self,
        expires: u32,
        auth_action: AuthAction,
        now: Instant,
    ) -> Result<(), SipError> {
        self.mwi_session.cseq = self.mwi_session.cseq.saturating_add(1);
        match auth_action {
            AuthAction::Reset => self.mwi_session.auth.reset(),
            AuthAction::Keep => {}
            AuthAction::Retry(status_code, hdr_val) => {
                self.mwi_session.auth.record_retry(status_code, hdr_val);
            }
        }
        self.mwi_session.pending_expires = expires;
        let _ = self.mwi_session.active_tx.take();

        let branch = self.next_branch();
        let target_aor = self.mwi_target_uri();
        let request_uri = if self.mwi_session.remote_tag.is_some() {
            self.mwi_session
                .remote_target
                .clone()
                .unwrap_or_else(|| target_aor.clone())
        } else {
            target_aor.clone()
        };
        let contact = NameAddr::new(self.config.contact_uri()).to_string();

        let mut req = SipRequest::new(Method::Subscribe, request_uri);
        req.headers.add(
            "Via",
            Via::new(
                self.config.transport.via_proto(),
                format!("{}:{}", self.config.local_host, self.config.local_sip_port),
                branch,
            )
            .to_string(),
        );
        if self.mwi_session.remote_tag.is_some() {
            for route in &self.mwi_session.route_set {
                req.headers
                    .add("Route", NameAddr::new(route.clone()).to_string());
            }
        }
        req.headers.set(
            "From",
            self.config
                .local_from_name_addr()
                .with_tag(self.mwi_session.local_tag.clone())
                .to_string(),
        );
        let mut to_addr = NameAddr::new(target_aor);
        if let Some(tag) = &self.mwi_session.remote_tag {
            to_addr = to_addr.with_tag(tag.clone());
        }
        req.headers.set("To", to_addr.to_string());
        req.headers.set("Call-ID", self.mwi_session.call_id.clone());
        req.headers.set(
            "CSeq",
            CSeq::new(self.mwi_session.cseq, Method::Subscribe).to_string(),
        );
        req.headers.set("Max-Forwards", "70");
        req.headers.set("Contact", contact);
        req.headers.set("Event", MWI_EVENT_PACKAGE);
        req.headers.set("Accept", MWI_CONTENT_TYPE);
        req.headers.set("Expires", expires.to_string());
        req.headers.set("Allow", self.config.allow_methods_header());
        req.headers.set("Allow-Events", self.allow_events_header());
        req.headers.set("Supported", SUPPORTED_EXTENSIONS);
        req.headers
            .set("User-Agent", self.config.effective_user_agent());
        self.mwi_session.auth.apply(&mut req.headers);

        let tx_id = self.transactions.start_client_transaction(req, now)?;
        self.mwi_session.active_tx = Some(tx_id);
        Ok(())
    }

    fn allow_events_header(&self) -> &'static str {
        match (
            self.config.mwi_mode != MwiMode::Disabled,
            self.config.blf_presence_enabled,
        ) {
            (true, true) => ALLOW_EVENTS,
            (true, false) => "message-summary, dialog, refer",
            (false, true) => "dialog, presence, refer",
            (false, false) => "dialog, refer",
        }
    }

    fn remove_blf_session(&mut self, key: &str) {
        if let Some(removed) = self.blf_sessions.remove(key) {
            if let Some(tx_id) = removed.dialog.active_tx {
                self.tx_to_blf.remove(&tx_id);
            }
            if let Some(pres) = removed.presence {
                if let Some(tx_id) = pres.active_tx {
                    self.tx_to_blf.remove(&tx_id);
                }
            }
        }
        self.tx_to_blf.retain(|_, (k, _)| k != key);
        self.blf_order.retain(|k| k != key);
    }

    fn reset_all_blf_dialogs(&mut self, emit_offline: bool) {
        let keys = self.blf_order.clone();
        for key in keys {
            let is_unsub = self.blf_sessions.get(&key).is_some_and(|s| s.unsubscribing);
            if is_unsub {
                self.remove_blf_session(&key);
                continue;
            }
            let d_cid = self.next_call_id();
            let d_ltag = self.next_tag();
            let p_cid = self.next_call_id();
            let p_ltag = self.next_tag();
            if let Some(s) = self.blf_sessions.get_mut(&key) {
                if let Some(tx) = s.dialog.active_tx.take() {
                    self.tx_to_blf.remove(&tx);
                }
                if let Some(pres) = &mut s.presence {
                    if let Some(tx) = pres.active_tx.take() {
                        self.tx_to_blf.remove(&tx);
                    }
                }
                s.reset_all(d_cid, d_ltag, p_cid, p_ltag);
                if emit_offline {
                    self.emit_blf_offline_if_needed(&key);
                }
            }
        }
    }

    fn emit_blf_offline_if_needed(&mut self, key: &str) {
        if let Some(s) = self.blf_sessions.get_mut(key) {
            let offline = BlfSnapshot {
                status: BlfStatus::Offline,
                remote_uri: None,
                remote_display: None,
                pickup_replaces: None,
                note: None,
            };
            if s.last_emitted.as_ref() != Some(&offline) {
                s.last_emitted = Some(offline);
                self.pending_events.push_back(UaEvent::BlfUpdated {
                    target: s.target_uri.clone(),
                    status: BlfStatus::Offline,
                    remote_uri: None,
                    remote_display: None,
                    pickup_replaces: None,
                    note: None,
                });
            }
        }
    }

    fn start_blf_legs_if_ready(&mut self, key: &str, now: Instant) {
        let (start_pres, start_dlg) = self
            .blf_sessions
            .get(key)
            .filter(|s| !s.unsubscribing)
            .map(|s| {
                let p = self.config.blf_presence_enabled
                    && s.presence
                        .as_ref()
                        .is_some_and(PeerSubDialog::can_auto_start);
                let d = s.dialog.can_auto_start();
                (p, d)
            })
            .unwrap_or((false, false));

        // Start companion `Event: presence` before `Event: dialog` so PIDF state arrives first.
        if start_pres {
            if let Err(err) = self.start_blf_subscribe(
                key,
                BlfSubKind::Presence,
                DEFAULT_BLF_EXPIRES_SECS,
                AuthAction::Reset,
                now,
            ) {
                self.pending_events
                    .push_back(UaEvent::ProtocolWarning(err.to_string()));
            }
        }
        if start_dlg {
            if let Err(err) = self.start_blf_subscribe(
                key,
                BlfSubKind::Dialog,
                DEFAULT_BLF_EXPIRES_SECS,
                AuthAction::Reset,
                now,
            ) {
                self.pending_events
                    .push_back(UaEvent::ProtocolWarning(err.to_string()));
            }
        }
    }

    fn evaluate_blf_snapshot(session: &BlfSubSession) -> Option<BlfSnapshot> {
        let presence_snapshot = |outcome: &PresenceLegOutcome,
                                 pres_in_flight: bool,
                                 fallback_detail: Option<&str>|
         -> Option<BlfSnapshot> {
            match outcome {
                PresenceLegOutcome::Open {
                    dnd: true, note, ..
                } => Some(BlfSnapshot {
                    status: BlfStatus::Busy,
                    remote_uri: None,
                    remote_display: None,
                    pickup_replaces: None,
                    note: note.clone().or_else(|| Some("Do Not Disturb".to_string())),
                }),
                PresenceLegOutcome::Open {
                    busy_fallback: true,
                    note,
                    ..
                } => Some(BlfSnapshot {
                    status: BlfStatus::Busy,
                    remote_uri: None,
                    remote_display: None,
                    pickup_replaces: None,
                    note: note.clone(),
                }),
                PresenceLegOutcome::Open { note, .. } => Some(BlfSnapshot {
                    status: BlfStatus::Idle,
                    remote_uri: None,
                    remote_display: None,
                    pickup_replaces: None,
                    note: note.clone(),
                }),
                PresenceLegOutcome::Closed { note } => Some(BlfSnapshot {
                    status: BlfStatus::Offline,
                    remote_uri: None,
                    remote_display: None,
                    pickup_replaces: None,
                    note: note
                        .clone()
                        .or_else(|| Some("Extension unregistered".to_string())),
                }),
                PresenceLegOutcome::Unavailable { detail } => Some(BlfSnapshot {
                    status: BlfStatus::Unavailable,
                    remote_uri: None,
                    remote_display: None,
                    pickup_replaces: None,
                    note: Some(detail.clone()),
                }),
                PresenceLegOutcome::OfflineTransient => Some(BlfSnapshot {
                    status: BlfStatus::Offline,
                    remote_uri: None,
                    remote_display: None,
                    pickup_replaces: None,
                    note: None,
                }),
                PresenceLegOutcome::Unsupported { .. } => fallback_detail.map(|d| BlfSnapshot {
                    status: BlfStatus::Unavailable,
                    remote_uri: None,
                    remote_display: None,
                    pickup_replaces: None,
                    note: Some(d.to_string()),
                }),
                PresenceLegOutcome::Unknown => {
                    if pres_in_flight {
                        None
                    } else {
                        fallback_detail.map(|d| BlfSnapshot {
                            status: BlfStatus::Unavailable,
                            remote_uri: None,
                            remote_display: None,
                            pickup_replaces: None,
                            note: Some(d.to_string()),
                        })
                    }
                }
            }
        };

        let pres_in_flight = session
            .presence
            .as_ref()
            .is_some_and(|p| p.active_tx.is_some() && !p.halted_until_reregister);

        match &session.dialog_outcome {
            DialogLegOutcome::Active => {
                let (dlg_status, active_entry) =
                    DialogInfoDocument::aggregate_dialogs(&session.dialogs);
                match dlg_status {
                    BlfStatus::Ringing => Some(BlfSnapshot {
                        status: BlfStatus::Ringing,
                        remote_uri: active_entry.and_then(|e| e.remote_uri.clone()),
                        remote_display: active_entry.and_then(|e| e.remote_display.clone()),
                        pickup_replaces: active_entry.and_then(BlfDialogEntry::pickup_replaces),
                        note: None,
                    }),
                    BlfStatus::Busy => Some(BlfSnapshot {
                        status: BlfStatus::Busy,
                        remote_uri: active_entry.and_then(|e| e.remote_uri.clone()),
                        remote_display: active_entry.and_then(|e| e.remote_display.clone()),
                        pickup_replaces: None,
                        note: None,
                    }),
                    _ => match &session.presence_outcome {
                        PresenceLegOutcome::Closed { note } => Some(BlfSnapshot {
                            status: BlfStatus::Offline,
                            remote_uri: None,
                            remote_display: None,
                            pickup_replaces: None,
                            note: note
                                .clone()
                                .or_else(|| Some("Extension unregistered".to_string())),
                        }),
                        PresenceLegOutcome::Open {
                            dnd: true, note, ..
                        } => Some(BlfSnapshot {
                            status: BlfStatus::Busy,
                            remote_uri: None,
                            remote_display: None,
                            pickup_replaces: None,
                            note: note.clone().or_else(|| Some("Do Not Disturb".to_string())),
                        }),
                        PresenceLegOutcome::Open { note, .. } => Some(BlfSnapshot {
                            status: BlfStatus::Idle,
                            remote_uri: None,
                            remote_display: None,
                            pickup_replaces: None,
                            note: note.clone(),
                        }),
                        PresenceLegOutcome::Unknown
                        | PresenceLegOutcome::Unsupported { .. }
                        | PresenceLegOutcome::Unavailable { .. }
                        | PresenceLegOutcome::OfflineTransient => Some(BlfSnapshot {
                            status: BlfStatus::Idle,
                            remote_uri: None,
                            remote_display: None,
                            pickup_replaces: None,
                            note: None,
                        }),
                    },
                }
            }
            DialogLegOutcome::Pending => match &session.presence_outcome {
                PresenceLegOutcome::Closed { note } => Some(BlfSnapshot {
                    status: BlfStatus::Offline,
                    remote_uri: None,
                    remote_display: None,
                    pickup_replaces: None,
                    note: note
                        .clone()
                        .or_else(|| Some("Extension unregistered".to_string())),
                }),
                _ => None,
            },
            DialogLegOutcome::Unsupported { detail } => {
                if session.presence.is_some() {
                    presence_snapshot(&session.presence_outcome, pres_in_flight, Some(detail))
                } else {
                    Some(BlfSnapshot {
                        status: BlfStatus::Unavailable,
                        remote_uri: None,
                        remote_display: None,
                        pickup_replaces: None,
                        note: Some(detail.clone()),
                    })
                }
            }
            DialogLegOutcome::Unavailable { detail } => Some(BlfSnapshot {
                status: BlfStatus::Unavailable,
                remote_uri: None,
                remote_display: None,
                pickup_replaces: None,
                note: Some(detail.clone()),
            }),
            DialogLegOutcome::OfflineTransient => Some(BlfSnapshot {
                status: BlfStatus::Offline,
                remote_uri: None,
                remote_display: None,
                pickup_replaces: None,
                note: None,
            }),
        }
    }

    fn publish_blf_snapshot_if_changed(&mut self, key: &str) {
        let Some(session) = self.blf_sessions.get_mut(key) else {
            return;
        };
        if session.unsubscribing {
            return;
        }
        let Some(snapshot) = Self::evaluate_blf_snapshot(session) else {
            return;
        };
        if session.last_emitted.as_ref() != Some(&snapshot) {
            session.last_emitted = Some(snapshot.clone());
            self.pending_events.push_back(UaEvent::BlfUpdated {
                target: session.target_uri.clone(),
                status: snapshot.status,
                remote_uri: snapshot.remote_uri,
                remote_display: snapshot.remote_display,
                pickup_replaces: snapshot.pickup_replaces,
                note: snapshot.note,
            });
        }
    }

    fn blf_request_uri(target_uri: &SipUri, leg: &PeerSubDialog) -> SipUri {
        if leg.remote_tag.is_some() {
            leg.remote_target
                .clone()
                .unwrap_or_else(|| target_uri.clone())
        } else {
            target_uri.clone()
        }
    }

    fn start_blf_subscribe(
        &mut self,
        key: &str,
        kind: BlfSubKind,
        expires: u32,
        auth_action: AuthAction,
        now: Instant,
    ) -> Result<(), SipError> {
        let branch = self.next_branch();
        let allow_events = self.allow_events_header();
        let (event_hdr, accept_hdr) = match kind {
            BlfSubKind::Dialog => (BLF_EVENT_PACKAGE, BLF_CONTENT_TYPE),
            BlfSubKind::Presence => (PRESENCE_EVENT_PACKAGE, PRESENCE_ACCEPT_HEADER),
        };
        let req = {
            let Some(session) = self.blf_sessions.get_mut(key) else {
                return Ok(());
            };
            let target_uri = session.target_uri.clone();
            let Some(leg) = session.leg_mut(kind) else {
                return Ok(());
            };
            leg.cseq = leg.cseq.saturating_add(1);
            match auth_action {
                AuthAction::Reset => leg.auth.reset(),
                AuthAction::Keep => {}
                AuthAction::Retry(status_code, hdr_val) => {
                    leg.auth.record_retry(status_code, hdr_val);
                }
            }
            leg.pending_expires = expires;
            if let Some(old_tx) = leg.active_tx.take() {
                self.tx_to_blf.remove(&old_tx);
            }

            let request_uri = Self::blf_request_uri(&target_uri, leg);
            let mut req = SipRequest::new(Method::Subscribe, request_uri);
            req.headers.add(
                "Via",
                Via::new(
                    self.config.transport.via_proto(),
                    format!("{}:{}", self.config.local_host, self.config.local_sip_port),
                    branch,
                )
                .to_string(),
            );
            if leg.remote_tag.is_some() {
                for route in &leg.route_set {
                    req.headers
                        .add("Route", NameAddr::new(route.clone()).to_string());
                }
            }
            req.headers.set(
                "From",
                self.config
                    .local_from_name_addr()
                    .with_tag(leg.local_tag.clone())
                    .to_string(),
            );
            let mut to_addr = NameAddr::new(target_uri);
            if let Some(tag) = &leg.remote_tag {
                to_addr = to_addr.with_tag(tag.clone());
            }
            req.headers.set("To", to_addr.to_string());
            req.headers.set("Call-ID", leg.call_id.clone());
            req.headers
                .set("CSeq", CSeq::new(leg.cseq, Method::Subscribe).to_string());
            req.headers.set("Max-Forwards", "70");
            req.headers.set(
                "Contact",
                NameAddr::new(self.config.contact_uri()).to_string(),
            );
            req.headers.set("Event", event_hdr);
            req.headers.set("Accept", accept_hdr);
            req.headers.set("Expires", expires.to_string());
            req.headers.set("Allow", self.config.allow_methods_header());
            req.headers.set("Allow-Events", allow_events);
            req.headers.set("Supported", SUPPORTED_EXTENSIONS);
            req.headers
                .set("User-Agent", self.config.effective_user_agent());
            leg.auth.apply(&mut req.headers);
            req
        };

        let tx_id = self.transactions.start_client_transaction(req, now)?;
        if let Some(leg) = self.blf_sessions.get_mut(key).and_then(|s| s.leg_mut(kind)) {
            leg.active_tx = Some(tx_id.clone());
        }
        self.tx_to_blf.insert(tx_id, (key.to_string(), kind));
        Ok(())
    }

    fn build_invite_request(
        config: &UaConfig,
        call: &CallSession,
        branch: &str,
        sdp: &SdpSession,
    ) -> SipRequest {
        let mut req = SipRequest::new(Method::Invite, call.remote_uri.clone())
            .with_body("application/sdp", sdp.to_string().into_bytes());
        req.headers.add(
            "Via",
            Via::new(
                config.transport.via_proto(),
                format!("{}:{}", config.local_host, config.local_sip_port),
                branch,
            )
            .to_string(),
        );
        req.headers.set(
            "From",
            call.local_name_addr(config.display_name.as_deref())
                .to_string(),
        );
        req.headers
            .set("To", NameAddr::new(call.remote_uri.clone()).to_string());
        req.headers.set("Call-ID", call.call_id.clone());
        req.headers.set(
            "CSeq",
            CSeq::new(call.local_cseq, Method::Invite).to_string(),
        );
        req.headers.set("Max-Forwards", "70");
        req.headers
            .set("Contact", NameAddr::new(config.contact_uri()).to_string());
        req.headers.set("Allow", config.allow_methods_header());
        req.headers.set("Supported", SUPPORTED_EXTENSIONS);
        req.headers.set("User-Agent", config.effective_user_agent());
        if let Some(se) = call.session_expires_secs {
            req.headers.set("Session-Expires", se.to_string());
            req.headers
                .set("Min-SE", call.min_se_secs.max(1).to_string());
        }
        if let Some(rep) = &call.replaces_header {
            req.headers.set("Replaces", rep.to_string());
        }
        if let Some(pai) = &config.asserted_identity {
            req.headers.set("P-Asserted-Identity", pai.to_string());
        }
        if let Some(priv_val) = &config.privacy {
            req.headers.set("Privacy", priv_val.clone());
        }
        call.invite_auth.apply(&mut req.headers);
        req
    }

    fn build_in_dialog_invite(
        config: &UaConfig,
        call: &CallSession,
        branch: &str,
        sdp: &SdpSession,
    ) -> SipRequest {
        let mut req = SipRequest::new(Method::Invite, call.remote_target.clone())
            .with_body("application/sdp", sdp.to_string().into_bytes());
        req.headers.add(
            "Via",
            Via::new(
                config.transport.via_proto(),
                format!("{}:{}", config.local_host, config.local_sip_port),
                branch,
            )
            .to_string(),
        );
        for route in &call.route_set {
            req.headers
                .add("Route", NameAddr::new(route.clone()).to_string());
        }
        req.headers.set(
            "From",
            call.local_name_addr(config.display_name.as_deref())
                .to_string(),
        );
        req.headers.set("To", call.remote_name_addr().to_string());
        req.headers.set("Call-ID", call.call_id.clone());
        req.headers.set(
            "CSeq",
            CSeq::new(call.local_cseq, Method::Invite).to_string(),
        );
        req.headers.set("Max-Forwards", "70");
        req.headers
            .set("Contact", NameAddr::new(config.contact_uri()).to_string());
        req.headers.set("Allow", config.allow_methods_header());
        req.headers.set("Supported", SUPPORTED_EXTENSIONS);
        req.headers.set("User-Agent", config.effective_user_agent());
        if let Some(se) = call.session_expires_secs {
            let refresher = if call.session_refresher_is_local {
                Some(SessionRefresher::Uac)
            } else {
                None
            };
            req.headers.set(
                "Session-Expires",
                SessionExpires::new(se, refresher).to_string(),
            );
            req.headers
                .set("Min-SE", call.min_se_secs.max(1).to_string());
        }
        call.invite_auth.apply(&mut req.headers);
        req
    }

    fn build_in_dialog_update(
        config: &UaConfig,
        call: &CallSession,
        branch: &str,
        sdp: Option<&SdpSession>,
    ) -> SipRequest {
        let mut req = SipRequest::new(Method::Update, call.remote_target.clone());
        if let Some(s) = sdp {
            req = req.with_body("application/sdp", s.to_string().into_bytes());
        }
        req.headers.add(
            "Via",
            Via::new(
                config.transport.via_proto(),
                format!("{}:{}", config.local_host, config.local_sip_port),
                branch,
            )
            .to_string(),
        );
        for route in &call.route_set {
            req.headers
                .add("Route", NameAddr::new(route.clone()).to_string());
        }
        req.headers.set(
            "From",
            call.local_name_addr(config.display_name.as_deref())
                .to_string(),
        );
        req.headers.set("To", call.remote_name_addr().to_string());
        req.headers.set("Call-ID", call.call_id.clone());
        req.headers.set(
            "CSeq",
            CSeq::new(call.local_cseq, Method::Update).to_string(),
        );
        req.headers.set("Max-Forwards", "70");
        req.headers
            .set("Contact", NameAddr::new(config.contact_uri()).to_string());
        req.headers.set("Supported", SUPPORTED_EXTENSIONS);
        req.headers.set("User-Agent", config.effective_user_agent());
        if let Some(se) = call.session_expires_secs {
            let refresher = if call.session_refresher_is_local {
                Some(SessionRefresher::Uac)
            } else {
                None
            };
            req.headers.set(
                "Session-Expires",
                SessionExpires::new(se, refresher).to_string(),
            );
            req.headers
                .set("Min-SE", call.min_se_secs.max(1).to_string());
        }
        call.update_auth.apply(&mut req.headers);
        req
    }

    fn build_ack_for_2xx(&mut self, call: &CallSession, invite_cseq: u32) -> SipRequest {
        let branch = self.next_branch();
        let mut ack = SipRequest::new(Method::Ack, call.remote_target.clone());
        ack.headers.add(
            "Via",
            Via::new(
                self.config.transport.via_proto(),
                format!("{}:{}", self.config.local_host, self.config.local_sip_port),
                branch,
            )
            .to_string(),
        );
        for route in &call.route_set {
            ack.headers
                .add("Route", NameAddr::new(route.clone()).to_string());
        }
        ack.headers.set(
            "From",
            call.local_name_addr(self.config.display_name.as_deref())
                .to_string(),
        );
        ack.headers.set("To", call.remote_name_addr().to_string());
        ack.headers.set("Call-ID", call.call_id.clone());
        ack.headers
            .set("CSeq", CSeq::new(invite_cseq, Method::Ack).to_string());
        ack.headers.set("Max-Forwards", "70");
        call.invite_auth.apply(&mut ack.headers);
        ack
    }

    fn cancel_grace_duration(&self) -> Duration {
        self.config
            .timers
            .t1
            .clamp(Duration::from_millis(1), Duration::from_secs(60))
            .saturating_mul(8)
    }

    fn send_cancel_for_call_with_reason(
        &mut self,
        call_id: &str,
        reason: Option<ReasonHeader>,
        now: Instant,
    ) -> Result<(), SipError> {
        let cancel_t1 = self
            .config
            .timers
            .t1
            .clamp(Duration::from_millis(1), Duration::from_secs(60));
        let cancel_dl = now + cancel_t1.saturating_mul(64);
        let orig_req = {
            let call = self
                .calls
                .get_mut(call_id)
                .ok_or_else(|| SipError::TransactionError(format!("unknown call {call_id}")))?;
            call.state = CallState::Cancelling;
            call.cancel_deadline = Some(cancel_dl);
            call.cancel_2xx_received = false;
            call.pending_cancel = false;
            call.pending_cancel_reason = None;
            call.active_invite_req.clone().ok_or_else(|| {
                SipError::TransactionError("missing original INVITE request for CANCEL".to_string())
            })?
        };

        // RFC 3261 §9.1: CANCEL reuses the INVITE's Request-URI, top Via branch, From, To, Call-ID, and CSeq number.
        let mut cancel = SipRequest::new(Method::Cancel, orig_req.uri.clone());
        if let Some(via) = orig_req.headers.get("Via") {
            cancel.headers.add("Via", via);
        }
        for route in orig_req.headers.get_all("Route") {
            cancel.headers.add("Route", route);
        }
        if let Some(from) = orig_req.headers.get("From") {
            cancel.headers.set("From", from);
        }
        if let Some(to) = orig_req.headers.get("To") {
            cancel.headers.set("To", to);
        }
        if let Some(cid) = orig_req.headers.get("Call-ID") {
            cancel.headers.set("Call-ID", cid);
        }
        let inv_seq = orig_req.cseq()?.seq;
        cancel
            .headers
            .set("CSeq", CSeq::new(inv_seq, Method::Cancel).to_string());
        cancel.headers.set("Max-Forwards", "70");
        if let Some(r) = reason {
            cancel.headers.set("Reason", r.to_string());
        }

        let tx_id = self.transactions.start_client_transaction(cancel, now)?;
        self.tx_to_call
            .insert(tx_id, (call_id.to_string(), CallTxKind::Cancel));
        Ok(())
    }

    fn send_bye_for_call(
        &mut self,
        call_id: &str,
        auth_retry: Option<(u16, String)>,
        now: Instant,
    ) -> Result<(), SipError> {
        self.send_bye_for_call_with_reason(call_id, auth_retry, None, now)
    }

    fn send_bye_for_call_with_reason(
        &mut self,
        call_id: &str,
        auth_retry: Option<(u16, String)>,
        reason: Option<ReasonHeader>,
        now: Instant,
    ) -> Result<(), SipError> {
        let branch = self.next_branch();
        let req = {
            let call = self
                .calls
                .get_mut(call_id)
                .ok_or_else(|| SipError::TransactionError(format!("unknown call {call_id}")))?;
            call.local_cseq += 1;
            call.state = CallState::Terminating;
            call.session_refresh_at = None;
            call.session_expire_at = None;
            call.cancel_deadline = None;
            call.cancel_2xx_received = false;
            call.bye_deadline = None;
            call.pending_reliable_1xx = None;
            call.pending_glare_retry = None;
            call.awaiting_ack = None;
            call.awaiting_ack_sdp = None;
            match auth_retry {
                Some((code, hdr_val)) => call.bye_auth.record_retry(code, hdr_val),
                None => call.bye_auth.reset(),
            }

            let mut bye = SipRequest::new(Method::Bye, call.remote_target.clone());
            bye.headers.add(
                "Via",
                Via::new(
                    self.config.transport.via_proto(),
                    format!("{}:{}", self.config.local_host, self.config.local_sip_port),
                    branch,
                )
                .to_string(),
            );
            for route in &call.route_set {
                bye.headers
                    .add("Route", NameAddr::new(route.clone()).to_string());
            }
            bye.headers.set(
                "From",
                call.local_name_addr(self.config.display_name.as_deref())
                    .to_string(),
            );
            bye.headers.set("To", call.remote_name_addr().to_string());
            bye.headers.set("Call-ID", call.call_id.clone());
            bye.headers
                .set("CSeq", CSeq::new(call.local_cseq, Method::Bye).to_string());
            bye.headers.set("Max-Forwards", "70");
            if let Some(r) = reason {
                bye.headers.set("Reason", r.to_string());
            }
            call.bye_auth.apply(&mut bye.headers);
            bye
        };

        let tx_id = self.transactions.start_client_transaction(req, now)?;
        if let Some(call) = self.calls.get_mut(call_id) {
            call.active_bye_tx = Some(tx_id.clone());
        }
        self.tx_to_call
            .insert(tx_id, (call_id.to_string(), CallTxKind::Bye));
        Ok(())
    }

    fn process_transaction_events(&mut self, events: Vec<TransactionEvent>, now: Instant) {
        for ev in events {
            match ev {
                TransactionEvent::ServerRequest { tx_id, request } => {
                    self.on_server_request(tx_id, request, now);
                }
                TransactionEvent::AckFor2xx(ack) => {
                    self.on_ack_for_2xx(ack, now);
                }
                TransactionEvent::ServerAckReceived(_) => {}
                TransactionEvent::ClientProvisional { tx_id, response } => {
                    self.on_client_provisional(tx_id, response, now);
                }
                TransactionEvent::ClientFinal { tx_id, response } => {
                    self.on_client_final(tx_id, response, now);
                }
                TransactionEvent::Unmatched2xx(response) => {
                    self.on_unmatched_2xx(response, now);
                }
                TransactionEvent::TransactionTimeout(tx_id) => {
                    self.on_transaction_timeout(tx_id, now);
                }
                TransactionEvent::TransactionTerminated(tx_id) => {
                    self.tx_to_call.remove(&tx_id);
                    self.tx_to_blf.remove(&tx_id);
                }
                TransactionEvent::ProtocolWarning(msg) => {
                    self.pending_events.push_back(UaEvent::ProtocolWarning(msg));
                }
            }
        }
    }

    fn ensure_response_to_tag(&mut self, resp: &mut SipResponse, dialog_tag: Option<&str>) {
        if resp.status_code == 100 {
            return;
        }
        if let Ok(mut to) = resp.to() {
            if to.tag.is_none() {
                let tag = match dialog_tag {
                    Some(t) => t.to_string(),
                    None => self.next_tag(),
                };
                to.tag = Some(tag);
                resp.headers.set("To", to.to_string());
            }
        }
    }

    fn send_uas_response(
        &mut self,
        tx_id: &TransactionId,
        mut resp: SipResponse,
        dialog_tag: Option<&str>,
        now: Instant,
    ) {
        self.ensure_response_to_tag(&mut resp, dialog_tag);
        if let Ok(events) = self.transactions.send_server_response(tx_id, resp, now) {
            self.process_transaction_events(events, now);
        }
    }

    fn on_server_request(&mut self, tx_id: TransactionId, request: SipRequest, now: Instant) {
        match request.method {
            Method::Options => {
                if let Ok(mut resp) = request.create_response(200, "OK") {
                    resp.headers
                        .set("Allow", self.config.allow_methods_header());
                    resp.headers.set("Allow-Events", self.allow_events_header());
                    resp.headers.set("Supported", SUPPORTED_EXTENSIONS);
                    self.send_uas_response(&tx_id, resp, None, now);
                }
            }
            Method::Invite => {
                self.on_inbound_invite(tx_id, request, now);
            }
            Method::Cancel => {
                self.on_inbound_cancel(tx_id, request, now);
            }
            Method::Bye => {
                self.on_inbound_bye(tx_id, request, now);
            }
            Method::Update => {
                self.on_inbound_update(tx_id, request, now);
            }
            Method::Prack => {
                self.on_inbound_prack(tx_id, request, now);
            }
            Method::Refer => {
                self.on_inbound_refer(tx_id, request, now);
            }
            Method::Notify => {
                self.on_inbound_notify(tx_id, request, now);
            }
            Method::Info => {
                self.on_inbound_info(tx_id, request, now);
            }
            Method::Message => {
                self.on_inbound_message(tx_id, request, now);
            }
            _ => {
                if let Ok(mut resp) = request.create_response(405, "Method Not Allowed") {
                    resp.headers
                        .set("Allow", self.config.allow_methods_header());
                    self.send_uas_response(&tx_id, resp, None, now);
                }
            }
        }
    }

    fn on_inbound_invite(&mut self, tx_id: TransactionId, request: SipRequest, now: Instant) {
        let call_id = match request.call_id() {
            Ok(id) => id.to_string(),
            Err(err) => {
                self.pending_events
                    .push_back(UaEvent::ProtocolWarning(err.to_string()));
                return;
            }
        };

        let to = match request.to() {
            Ok(t) => t,
            Err(err) => {
                self.pending_events
                    .push_back(UaEvent::ProtocolWarning(err.to_string()));
                return;
            }
        };

        // Check for in-dialog re-INVITE matching an active call (RFC 3261 §12.2.2 & §14.2).
        if let Some(to_tag) = to.tag.as_deref() {
            let from_tag = request.from().ok().and_then(|f| f.tag);
            let req_cseq = request.cseq().ok().map(|c| c.seq);

            enum ReInviteAction {
                Process,
                Glare491(String),
                OutOfOrder500(String),
                NotFound481,
            }

            let action = if let Some(existing) = self.calls.get_mut(&call_id) {
                let remote_tag_matches = match (&existing.remote_tag, &from_tag) {
                    (Some(expected), Some(actual)) => expected == actual,
                    (None, _) => true,
                    (Some(_), None) => false,
                };
                if existing.local_tag == to_tag && remote_tag_matches {
                    let ltag = existing.local_tag.clone();
                    if let (Some(rc), Some(prev)) = (req_cseq, existing.remote_cseq) {
                        if rc <= prev {
                            ReInviteAction::OutOfOrder500(ltag)
                        } else {
                            existing.remote_cseq = Some(rc);
                            match existing.state {
                                CallState::Established => ReInviteAction::Process,
                                CallState::ReInviting => ReInviteAction::Glare491(ltag),
                                _ => ReInviteAction::NotFound481,
                            }
                        }
                    } else {
                        if let Some(rc) = req_cseq {
                            existing.remote_cseq = Some(rc);
                        }
                        match existing.state {
                            CallState::Established => ReInviteAction::Process,
                            CallState::ReInviting => ReInviteAction::Glare491(ltag),
                            _ => ReInviteAction::NotFound481,
                        }
                    }
                } else {
                    ReInviteAction::NotFound481
                }
            } else {
                ReInviteAction::NotFound481
            };

            match action {
                ReInviteAction::Process => {
                    self.handle_inbound_reinvite(&call_id, tx_id, request, now);
                }
                ReInviteAction::Glare491(ltag) => {
                    if let Ok(resp) = request.create_response(491, "Request Pending") {
                        self.send_uas_response(&tx_id, resp, Some(&ltag), now);
                    }
                }
                ReInviteAction::OutOfOrder500(ltag) => {
                    if let Ok(resp) = request.create_response(500, "Server Internal Error") {
                        self.send_uas_response(&tx_id, resp, Some(&ltag), now);
                    }
                }
                ReInviteAction::NotFound481 => {
                    if let Ok(resp) =
                        request.create_response(481, "Call/Transaction Does Not Exist")
                    {
                        self.send_uas_response(&tx_id, resp, None, now);
                    }
                }
            }
            return;
        }

        if self.calls.contains_key(&call_id) {
            if let Ok(resp) = request.create_response(482, "Loop Detected") {
                self.send_uas_response(&tx_id, resp, None, now);
            }
            return;
        }

        // RFC 4028 §6: reject Session-Expires below local Min-SE with 422 Session Interval Too Small.
        if let Some(se_raw) = request.headers.get("Session-Expires") {
            if let Ok(se) = SessionExpires::parse(se_raw) {
                if se.delta_seconds < self.config.min_se_secs {
                    if let Ok(mut resp) = request.create_response(422, "Session Interval Too Small")
                    {
                        resp.headers
                            .set("Min-SE", self.config.min_se_secs.max(1).to_string());
                        self.send_uas_response(&tx_id, resp, None, now);
                    }
                    return;
                }
            }
        }

        // RFC 3891: validate optional Replaces header and match target dialog prior to accepting.
        let mut replaces_call_id = None;
        if let Some(rep_raw) = request.headers.get("Replaces") {
            let Ok(rep) = ReplacesHeader::parse_header_value(rep_raw) else {
                if let Ok(resp) = request.create_response(400, "Bad Replaces Header") {
                    self.send_uas_response(&tx_id, resp, None, now);
                }
                return;
            };
            let matches: Vec<(String, CallDirection, CallState)> = self
                .calls
                .iter()
                .filter(|(_, existing)| {
                    existing.call_id == rep.call_id
                        && existing.local_tag == rep.to_tag
                        && existing.remote_tag.as_deref() == Some(rep.from_tag.as_str())
                })
                .map(|(cid, existing)| (cid.clone(), existing.direction, existing.state))
                .collect();

            if matches.len() != 1 {
                if let Ok(resp) = request.create_response(481, "Call/Transaction Does Not Exist") {
                    self.send_uas_response(&tx_id, resp, None, now);
                }
                return;
            }
            let (old_cid, existing_dir, existing_state) = &matches[0];
            match existing_state {
                CallState::Terminating | CallState::Cancelling | CallState::Terminated => {
                    if let Ok(resp) = request.create_response(603, "Decline") {
                        self.send_uas_response(&tx_id, resp, None, now);
                    }
                    return;
                }
                CallState::Calling | CallState::Incoming | CallState::Ringing => {
                    // RFC 3891 §3: an early dialog NOT initiated by this UA MUST be rejected with 481.
                    if *existing_dir != CallDirection::Outbound {
                        if let Ok(resp) =
                            request.create_response(481, "Call/Transaction Does Not Exist")
                        {
                            self.send_uas_response(&tx_id, resp, None, now);
                        }
                        return;
                    }
                }
                CallState::Established | CallState::ReInviting => {
                    // RFC 3891 §3: confirmed dialog with `early-only` MUST be rejected with 486 Busy Here.
                    if rep.early_only {
                        if let Ok(resp) = request.create_response(486, "Busy Here") {
                            self.send_uas_response(&tx_id, resp, None, now);
                        }
                        return;
                    }
                }
            }
            let old_cid = old_cid.clone();
            let _ = self.hangup_with_reason(
                &old_cid,
                Some(ReasonHeader::sip(200, "Call replaced")),
                now,
            );
            replaces_call_id = Some(old_cid);
        }

        // Send 100 Trying immediately on valid new INVITE.
        if let Ok(r100) = request.create_response(100, "Trying") {
            if let Ok(events) = self.transactions.send_server_response(&tx_id, r100, now) {
                self.process_transaction_events(events, now);
            }
        }

        let from = match request.from() {
            Ok(f) => f,
            Err(err) => {
                self.pending_events
                    .push_back(UaEvent::ProtocolWarning(err.to_string()));
                return;
            }
        };
        let remote_sdp = parse_optional_sdp(&request.body);
        let caller_identity = CallerIdentity::from_headers(&request.headers);
        let remote_cseq = request.cseq().ok().map(|c| c.seq);
        let remote_target = match request.contact() {
            Ok(Some(c)) => c.uri,
            _ => from.uri.clone(),
        };
        let route_set = extract_record_routes(&request.headers, false);
        let branch = request
            .top_via()
            .ok()
            .and_then(|v| v.branch)
            .unwrap_or_default();

        let local_tag = self.next_tag();
        let sdp_sid = self.next_numeric_id();

        let call = CallSession {
            call_id: call_id.clone(),
            direction: CallDirection::Inbound,
            state: CallState::Incoming,
            local_tag,
            remote_tag: from.tag.clone(),
            local_uri: to.uri.clone(),
            remote_uri: from.uri.clone(),
            remote_target,
            route_set,
            local_cseq: 1,
            remote_cseq,
            local_rtp_port: 0,
            sdp_session_id: sdp_sid,
            sdp_version: 1,
            local_sdp: None,
            remote_sdp: remote_sdp.clone(),
            negotiated_codecs: Vec::new(),
            local_crypto: Vec::new(),
            negotiated_srtp: None,
            local_hold: false,
            remote_hold: remote_sdp
                .as_ref()
                .is_some_and(|s| is_remote_hold(s.direction)),
            local_rseq: 0,
            pending_reliable_1xx: None,
            last_remote_rseq: None,
            session_expires_secs: None,
            min_se_secs: self.config.min_se_secs.max(1),
            session_refresher_is_local: false,
            session_refresh_at: None,
            session_expire_at: None,
            session_timer_retries: 0,
            cancel_deadline: None,
            cancel_2xx_received: false,
            bye_deadline: None,
            pending_reinvite_rollback: None,
            pending_glare_retry: None,
            glare_attempts: 0,
            replaces_header: None,
            active_invite_tx: None,
            active_invite_req: None,
            active_update_tx: None,
            active_update_req: None,
            active_refer_uri: None,
            active_info_payload: None,
            active_bye_tx: None,
            inbound_invite_tx: Some(tx_id),
            inbound_invite_req: Some(request),
            inbound_invite_branch: Some(branch),
            pending_cancel: false,
            pending_cancel_reason: None,
            received_provisional: false,
            invite_auth: AuthRetryState::default(),
            bye_auth: AuthRetryState::default(),
            update_auth: AuthRetryState::default(),
            refer_auth: AuthRetryState::default(),
            info_auth: AuthRetryState::default(),
            last_ack_for_2xx: None,
            awaiting_ack: None,
            awaiting_ack_sdp: None,
        };
        self.calls.insert(call_id.clone(), call);

        self.pending_events.push_back(UaEvent::IncomingCall {
            call_id,
            from,
            to,
            remote_sdp,
            caller_identity,
            replaces_call_id,
        });
    }

    fn handle_inbound_reinvite(
        &mut self,
        call_id: &str,
        tx_id: TransactionId,
        request: SipRequest,
        now: Instant,
    ) {
        let local_tag = self.calls.get(call_id).map(|c| c.local_tag.clone());
        if let Some(se_raw) = request.headers.get("Session-Expires") {
            if let Ok(se) = SessionExpires::parse(se_raw) {
                if se.delta_seconds < self.config.min_se_secs {
                    if let Ok(mut resp) = request.create_response(422, "Session Interval Too Small")
                    {
                        resp.headers
                            .set("Min-SE", self.config.min_se_secs.max(1).to_string());
                        self.send_uas_response(&tx_id, resp, local_tag.as_deref(), now);
                    }
                    return;
                }
            }
        }

        let Some(remote_sdp) = parse_optional_sdp(&request.body) else {
            if !request.body.is_empty() {
                if let Ok(resp) = request.create_response(488, "Not Acceptable Here") {
                    self.send_uas_response(&tx_id, resp, local_tag.as_deref(), now);
                }
                return;
            }
            // RFC 3261 §14.1: delayed offer re-INVITE — send current local SDP offer in 200 OK,
            // then apply remote SDP answer upon ACK.
            let Ok(srtp_mode) = self.config.effective_srtp_mode() else {
                if let Ok(resp) = request.create_response(488, "Not Acceptable Here") {
                    self.send_uas_response(&tx_id, resp, local_tag.as_deref(), now);
                }
                return;
            };
            if self
                .calls
                .get(call_id)
                .is_some_and(|c| c.local_crypto.is_empty())
                && matches!(srtp_mode, SrtpMode::SdesOptional | SrtpMode::SdesRequired)
            {
                let cands = self.generate_sdes_candidates(call_id);
                if let Some(c) = self.calls.get_mut(call_id) {
                    c.local_crypto = cands;
                }
            }
            let Some((local_rtp_port, sdp_sid, sdp_version, dir, codecs, local_crypto)) =
                self.calls.get_mut(call_id).map(|c| {
                    c.sdp_version += 1;
                    let dir = if c.local_hold && c.remote_hold {
                        Direction::Inactive
                    } else if c.local_hold {
                        Direction::SendOnly
                    } else {
                        Direction::SendRecv
                    };
                    // RFC 3261 §14.1 / RFC 3264 §8: advertise full local codec capabilities in a delayed re-INVITE offer.
                    let codecs = self.config.supported_codecs.clone();
                    (
                        c.local_rtp_port,
                        c.sdp_session_id.clone(),
                        c.sdp_version,
                        dir,
                        codecs,
                        c.local_crypto.clone(),
                    )
                })
            else {
                return;
            };
            if local_rtp_port == 0 {
                if let Ok(resp) = request.create_response(488, "Not Acceptable Here") {
                    self.send_uas_response(&tx_id, resp, local_tag.as_deref(), now);
                }
                return;
            }
            let offer_sdp = self.build_local_offer_sdp(
                srtp_mode,
                &sdp_sid,
                sdp_version,
                &self.config.local_host,
                local_rtp_port,
                dir,
                codecs,
                &local_crypto,
            );
            let Ok(mut resp) = request.create_response(200, "OK") else {
                return;
            };
            resp = resp.with_body("application/sdp", offer_sdp.to_string().into_bytes());
            resp.headers.set(
                "Contact",
                NameAddr::new(self.config.contact_uri()).to_string(),
            );
            resp.headers
                .set("Allow", self.config.allow_methods_header());
            resp.headers.set("Supported", SUPPORTED_EXTENSIONS);
            self.apply_uas_session_timer_to_response(call_id, &request, &mut resp, now);
            self.ensure_response_to_tag(&mut resp, local_tag.as_deref());

            if let Ok(events) = self
                .transactions
                .send_server_response(&tx_id, resp.clone(), now)
            {
                self.process_transaction_events(events, now);
            }

            let t1 = self
                .config
                .timers
                .t1
                .clamp(Duration::from_millis(1), Duration::from_secs(60));
            if let Some(call) = self.calls.get_mut(call_id) {
                call.local_sdp = Some(offer_sdp.clone());
                if !offer_sdp.crypto.is_empty() {
                    call.local_crypto = offer_sdp.crypto;
                }
                if let Ok(Some(c)) = request.contact() {
                    call.remote_target = c.uri;
                }
                call.awaiting_ack_sdp = Some(PendingAckSdpKind::ReInvite);
                call.awaiting_ack = Some(Pending2xxAck {
                    response: resp,
                    next_send_at: now + t1,
                    interval: t1,
                    deadline: now + t1.saturating_mul(64),
                });
            }
            return;
        };

        let (local_rtp_port, sdp_sid, sdp_version, local_hold, prev_remote_hold) =
            match self.calls.get_mut(call_id) {
                Some(c) => {
                    c.sdp_version += 1;
                    (
                        c.local_rtp_port,
                        c.sdp_session_id.clone(),
                        c.sdp_version,
                        c.local_hold,
                        c.remote_hold,
                    )
                }
                None => return,
            };

        let srtp_mode = match self.config.effective_srtp_mode() {
            Ok(m) => m,
            Err(_) => {
                if let Ok(resp) = request.create_response(488, "Not Acceptable Here") {
                    self.send_uas_response(&tx_id, resp, local_tag.as_deref(), now);
                }
                return;
            }
        };
        let local_candidates = match self.calls.get(call_id) {
            Some(c) if !c.local_crypto.is_empty() => c.local_crypto.clone(),
            _ => self.generate_sdes_candidates(call_id),
        };
        let negotiated_res = negotiate_offer_answer_with_srtp(
            &remote_sdp,
            &self.config.supported_codecs,
            &self.config.local_host,
            local_rtp_port,
            srtp_mode,
            &local_candidates,
        );
        let (mut answer_sdp, negotiated, negotiated_srtp) = match negotiated_res {
            Ok(triple) => triple,
            Err(_) => {
                if let Ok(resp) = request.create_response(488, "Not Acceptable Here") {
                    self.send_uas_response(&tx_id, resp, local_tag.as_deref(), now);
                }
                return;
            }
        };
        answer_sdp.origin_username = self.config.username.clone();
        answer_sdp.session_id = sdp_sid;
        answer_sdp.session_version = sdp_version.to_string();
        answer_sdp.direction = constrain_answer_direction(remote_sdp.direction, local_hold);
        let new_remote_hold = is_remote_hold(remote_sdp.direction);

        let Ok(mut resp) = request.create_response(200, "OK") else {
            return;
        };
        resp = resp.with_body("application/sdp", answer_sdp.to_string().into_bytes());
        resp.headers.set(
            "Contact",
            NameAddr::new(self.config.contact_uri()).to_string(),
        );
        resp.headers
            .set("Allow", self.config.allow_methods_header());
        resp.headers.set("Supported", SUPPORTED_EXTENSIONS);
        self.apply_uas_session_timer_to_response(call_id, &request, &mut resp, now);
        self.ensure_response_to_tag(&mut resp, local_tag.as_deref());

        if let Ok(events) = self
            .transactions
            .send_server_response(&tx_id, resp.clone(), now)
        {
            self.process_transaction_events(events, now);
        }

        let t1 = self.config.timers.t1.max(Duration::from_millis(1));
        if let Some(call) = self.calls.get_mut(call_id) {
            call.local_sdp = Some(answer_sdp.clone());
            call.remote_sdp = Some(remote_sdp.clone());
            if !answer_sdp.crypto.is_empty() {
                call.local_crypto = answer_sdp.crypto.clone();
            }
            call.negotiated_srtp = negotiated_srtp;
            call.remote_hold = new_remote_hold;
            call.negotiated_codecs = negotiated.clone();
            if let Ok(Some(c)) = request.contact() {
                call.remote_target = c.uri;
            }
            call.awaiting_ack_sdp = None;
            call.awaiting_ack = Some(Pending2xxAck {
                response: resp,
                next_send_at: now + t1,
                interval: t1,
                deadline: now + t1.min(Duration::from_secs(60)).saturating_mul(64),
            });
        }

        if new_remote_hold != prev_remote_hold {
            self.pending_events.push_back(UaEvent::CallHoldChanged {
                call_id: call_id.to_string(),
                local_hold,
                remote_hold: new_remote_hold,
            });
        }

        self.pending_events.push_back(UaEvent::CallMediaUpdated {
            call_id: call_id.to_string(),
            local_sdp: answer_sdp,
            remote_sdp,
            negotiated_codecs: negotiated,
        });
    }

    fn on_inbound_cancel(&mut self, tx_id: TransactionId, request: SipRequest, now: Instant) {
        let top_via = request.top_via().ok();
        let cancel_branch = top_via.as_ref().and_then(|v| v.branch.clone());
        let cancel_sent_by = top_via
            .as_ref()
            .map(|v| crate::transaction::normalize_sent_by(&v.sent_by));
        let call_id = request.call_id().ok().map(str::to_string);

        let matching_call = call_id.and_then(|cid| {
            let call = self.calls.get(&cid)?;
            let inv_sent_by = call
                .inbound_invite_tx
                .as_ref()
                .and_then(|t| t.sent_by.as_deref());
            if call.direction == CallDirection::Inbound
                && matches!(call.state, CallState::Incoming | CallState::Ringing)
                && call.inbound_invite_branch.as_deref() == cancel_branch.as_deref()
                && inv_sent_by == cancel_sent_by.as_deref()
            {
                Some((cid, call.local_tag.clone()))
            } else {
                None
            }
        });

        let (resp_code, dialog_tag) = if let Some((_, ref tag)) = matching_call {
            ((200, "OK"), Some(tag.clone()))
        } else {
            ((481, "Call/Transaction Does Not Exist"), None)
        };
        if let Ok(resp) = request.create_response(resp_code.0, resp_code.1) {
            self.send_uas_response(&tx_id, resp, dialog_tag.as_deref(), now);
        }

        if let Some((cid, local_tag)) = matching_call {
            let reason_header = extract_reason_header(&request.headers);
            if let Some(call) = self.calls.get_mut(&cid) {
                call.pending_reliable_1xx = None;
                if let (Some(inv_tx), Some(inv_req)) =
                    (&call.inbound_invite_tx, &call.inbound_invite_req)
                {
                    if let Ok(mut r487) = inv_req.create_response(487, "Request Terminated") {
                        if let Ok(mut to) = r487.to() {
                            to.tag = Some(local_tag);
                            r487.headers.set("To", to.to_string());
                        }
                        let _ = self.transactions.send_server_response(inv_tx, r487, now);
                    }
                }
            }
            self.terminate_call_with_reason(
                &cid,
                Some(487),
                "Request Terminated".to_string(),
                reason_header,
            );
        }
    }

    fn on_inbound_bye(&mut self, tx_id: TransactionId, request: SipRequest, now: Instant) {
        let call_id = request.call_id().ok().map(str::to_string);
        let to_tag = request.to().ok().and_then(|t| t.tag);
        let from_tag = request.from().ok().and_then(|f| f.tag);
        let req_cseq = request.cseq().ok().map(|c| c.seq);

        enum ByeAction {
            Accept { cid: String, local_tag: String },
            OutOfOrder500(String),
            NotFound481,
        }

        let action = if let Some(cid) = call_id {
            if let Some(call) = self.calls.get_mut(&cid) {
                let to_ok = to_tag.as_deref().is_none_or(|tt| tt == call.local_tag);
                let from_ok = match (&call.remote_tag, &from_tag) {
                    (Some(expected), Some(actual)) => expected == actual,
                    _ => true,
                };
                if to_ok && from_ok {
                    if let (Some(rc), Some(prev)) = (req_cseq, call.remote_cseq) {
                        if rc <= prev {
                            ByeAction::OutOfOrder500(call.local_tag.clone())
                        } else {
                            call.remote_cseq = Some(rc);
                            ByeAction::Accept {
                                cid,
                                local_tag: call.local_tag.clone(),
                            }
                        }
                    } else {
                        if let Some(rc) = req_cseq {
                            call.remote_cseq = Some(rc);
                        }
                        ByeAction::Accept {
                            cid,
                            local_tag: call.local_tag.clone(),
                        }
                    }
                } else {
                    ByeAction::NotFound481
                }
            } else {
                ByeAction::NotFound481
            }
        } else {
            ByeAction::NotFound481
        };

        match action {
            ByeAction::Accept { cid, local_tag } => {
                let reason_header = extract_reason_header(&request.headers);
                if let Ok(resp) = request.create_response(200, "OK") {
                    self.send_uas_response(&tx_id, resp, Some(&local_tag), now);
                }
                if let Some(call) = self.calls.get_mut(&cid) {
                    call.pending_reliable_1xx = None;
                    call.pending_glare_retry = None;
                    if call.direction == CallDirection::Inbound
                        && matches!(call.state, CallState::Incoming | CallState::Ringing)
                    {
                        if let (Some(inv_tx), Some(inv_req)) = (
                            call.inbound_invite_tx.take(),
                            call.inbound_invite_req.take(),
                        ) {
                            if let Ok(mut r487) = inv_req.create_response(487, "Request Terminated")
                            {
                                if let Ok(mut to) = r487.to() {
                                    to.tag = Some(local_tag.clone());
                                    r487.headers.set("To", to.to_string());
                                }
                                let _ = self.transactions.send_server_response(&inv_tx, r487, now);
                            }
                        }
                    }
                }
                self.terminate_call_with_reason(
                    &cid,
                    Some(200),
                    "Remote hangup".to_string(),
                    reason_header,
                );
            }
            ByeAction::OutOfOrder500(local_tag) => {
                if let Ok(resp) = request.create_response(500, "Server Internal Error") {
                    self.send_uas_response(&tx_id, resp, Some(&local_tag), now);
                }
            }
            ByeAction::NotFound481 => {
                if let Ok(resp) = request.create_response(481, "Call/Transaction Does Not Exist") {
                    self.send_uas_response(&tx_id, resp, None, now);
                }
            }
        }
    }

    fn check_in_dialog_request(&mut self, request: &SipRequest) -> InDialogCheck {
        let Ok(call_id) = request.call_id().map(str::to_string) else {
            return InDialogCheck::NotFound481;
        };
        let to_tag = request.to().ok().and_then(|t| t.tag);
        let from_tag = request.from().ok().and_then(|f| f.tag);
        let req_cseq = request.cseq().ok().map(|c| c.seq);

        let Some(call) = self.calls.get_mut(&call_id) else {
            return InDialogCheck::NotFound481;
        };
        let to_ok = to_tag.as_deref().is_some_and(|tt| tt == call.local_tag);
        let from_ok = match (&call.remote_tag, &from_tag) {
            (Some(expected), Some(actual)) => expected == actual,
            (None, _) => true,
            (Some(_), None) => false,
        };
        if !to_ok || !from_ok {
            return InDialogCheck::NotFound481;
        }
        if let (Some(rc), Some(prev)) = (req_cseq, call.remote_cseq) {
            if rc <= prev {
                return InDialogCheck::OutOfOrder500;
            }
            call.remote_cseq = Some(rc);
        } else if let Some(rc) = req_cseq {
            call.remote_cseq = Some(rc);
        }
        InDialogCheck::Valid(call_id)
    }

    fn send_simple_server_response(
        &mut self,
        tx_id: &TransactionId,
        request: &SipRequest,
        code: u16,
        reason: &str,
        now: Instant,
    ) {
        if let Ok(resp) = request.create_response(code, reason) {
            let dialog_tag = request
                .call_id()
                .ok()
                .and_then(|cid| self.calls.get(cid).map(|c| c.local_tag.clone()));
            self.send_uas_response(tx_id, resp, dialog_tag.as_deref(), now);
        }
    }

    fn on_inbound_update(&mut self, tx_id: TransactionId, request: SipRequest, now: Instant) {
        let call_id = match self.check_in_dialog_request(&request) {
            InDialogCheck::Valid(cid) => cid,
            InDialogCheck::OutOfOrder500 => {
                self.send_simple_server_response(
                    &tx_id,
                    &request,
                    500,
                    "Server Internal Error",
                    now,
                );
                return;
            }
            InDialogCheck::NotFound481 => {
                self.send_simple_server_response(
                    &tx_id,
                    &request,
                    481,
                    "Call/Transaction Does Not Exist",
                    now,
                );
                return;
            }
        };

        let local_tag = self.calls.get(&call_id).map(|c| c.local_tag.clone());
        if let Some(se_raw) = request.headers.get("Session-Expires") {
            if let Ok(se) = SessionExpires::parse(se_raw) {
                if se.delta_seconds < self.config.min_se_secs {
                    if let Ok(mut resp) = request.create_response(422, "Session Interval Too Small")
                    {
                        resp.headers
                            .set("Min-SE", self.config.min_se_secs.max(1).to_string());
                        self.send_uas_response(&tx_id, resp, local_tag.as_deref(), now);
                    }
                    return;
                }
            }
        }

        if request.body.is_empty() {
            let Ok(mut resp) = request.create_response(200, "OK") else {
                return;
            };
            resp.headers.set(
                "Contact",
                NameAddr::new(self.config.contact_uri()).to_string(),
            );
            resp.headers
                .set("Allow", self.config.allow_methods_header());
            resp.headers.set("Supported", SUPPORTED_EXTENSIONS);
            self.apply_uas_session_timer_to_response(&call_id, &request, &mut resp, now);
            self.send_uas_response(&tx_id, resp, local_tag.as_deref(), now);
            return;
        }

        // RFC 3311 §5.2 / RFC 6337: reject UPDATE carrying SDP with 491 if an offer/answer is already pending.
        let sdp_glare = self.calls.get(&call_id).is_some_and(|c| {
            c.state == CallState::ReInviting
                || c.active_update_req
                    .as_ref()
                    .is_some_and(|r| !r.body.is_empty())
                || c.pending_reliable_1xx
                    .as_ref()
                    .is_some_and(|p| !p.response.body.is_empty())
                || (c.direction == CallDirection::Outbound
                    && c.state == CallState::Calling
                    && c.remote_sdp.is_none())
        });
        if sdp_glare {
            self.send_simple_server_response(&tx_id, &request, 491, "Request Pending", now);
            return;
        }

        let Some(remote_sdp) = parse_optional_sdp(&request.body) else {
            self.send_simple_server_response(&tx_id, &request, 488, "Not Acceptable Here", now);
            return;
        };

        let (local_rtp_port, sdp_sid, sdp_version, local_hold, prev_remote_hold) =
            match self.calls.get_mut(&call_id) {
                Some(c) => {
                    c.sdp_version += 1;
                    (
                        c.local_rtp_port,
                        c.sdp_session_id.clone(),
                        c.sdp_version,
                        c.local_hold,
                        c.remote_hold,
                    )
                }
                None => return,
            };

        let Ok(srtp_mode) = self.config.effective_srtp_mode() else {
            self.send_simple_server_response(&tx_id, &request, 488, "Not Acceptable Here", now);
            return;
        };
        let local_candidates = match self.calls.get(&call_id) {
            Some(c) if !c.local_crypto.is_empty() => c.local_crypto.clone(),
            _ => self.generate_sdes_candidates(&call_id),
        };
        let Ok((mut answer_sdp, negotiated, negotiated_srtp)) = negotiate_offer_answer_with_srtp(
            &remote_sdp,
            &self.config.supported_codecs,
            &self.config.local_host,
            local_rtp_port,
            srtp_mode,
            &local_candidates,
        ) else {
            self.send_simple_server_response(&tx_id, &request, 488, "Not Acceptable Here", now);
            return;
        };
        answer_sdp.origin_username = self.config.username.clone();
        answer_sdp.session_id = sdp_sid;
        answer_sdp.session_version = sdp_version.to_string();
        answer_sdp.direction = constrain_answer_direction(remote_sdp.direction, local_hold);
        let new_remote_hold = is_remote_hold(remote_sdp.direction);

        let Ok(mut resp) = request.create_response(200, "OK") else {
            return;
        };
        resp = resp.with_body("application/sdp", answer_sdp.to_string().into_bytes());
        resp.headers.set(
            "Contact",
            NameAddr::new(self.config.contact_uri()).to_string(),
        );
        resp.headers
            .set("Allow", self.config.allow_methods_header());
        resp.headers.set("Supported", SUPPORTED_EXTENSIONS);
        self.apply_uas_session_timer_to_response(&call_id, &request, &mut resp, now);
        self.send_uas_response(&tx_id, resp, local_tag.as_deref(), now);

        if let Some(call) = self.calls.get_mut(&call_id) {
            call.local_sdp = Some(answer_sdp.clone());
            call.remote_sdp = Some(remote_sdp.clone());
            if !answer_sdp.crypto.is_empty() {
                call.local_crypto = answer_sdp.crypto.clone();
            }
            call.negotiated_srtp = negotiated_srtp;
            call.remote_hold = new_remote_hold;
            call.negotiated_codecs = negotiated.clone();
            if let Ok(Some(c)) = request.contact() {
                call.remote_target = c.uri;
            }
        }

        if new_remote_hold != prev_remote_hold {
            self.pending_events.push_back(UaEvent::CallHoldChanged {
                call_id: call_id.clone(),
                local_hold,
                remote_hold: new_remote_hold,
            });
        }
        self.pending_events.push_back(UaEvent::CallMediaUpdated {
            call_id,
            local_sdp: answer_sdp,
            remote_sdp,
            negotiated_codecs: negotiated,
        });
    }

    fn on_inbound_prack(&mut self, tx_id: TransactionId, request: SipRequest, now: Instant) {
        let call_id = match self.check_in_dialog_request(&request) {
            InDialogCheck::Valid(cid) => cid,
            InDialogCheck::OutOfOrder500 => {
                self.send_simple_server_response(
                    &tx_id,
                    &request,
                    500,
                    "Server Internal Error",
                    now,
                );
                return;
            }
            InDialogCheck::NotFound481 => {
                self.send_simple_server_response(
                    &tx_id,
                    &request,
                    481,
                    "Call/Transaction Does Not Exist",
                    now,
                );
                return;
            }
        };

        let Some(rack) = request
            .headers
            .get("RAck")
            .and_then(|v| RAck::parse(v).ok())
        else {
            self.send_simple_server_response(&tx_id, &request, 400, "Missing or Invalid RAck", now);
            return;
        };

        let valid_rack = self.calls.get_mut(&call_id).is_some_and(|c| {
            let matches_rseq = c
                .pending_reliable_1xx
                .as_ref()
                .is_some_and(|p| p.rseq == rack.rseq)
                || (c.local_rseq > 0 && rack.rseq <= c.local_rseq);
            let expected_inv_cseq = c
                .pending_reliable_1xx
                .as_ref()
                .map(|p| p.invite_cseq)
                .or_else(|| {
                    c.inbound_invite_req
                        .as_ref()
                        .and_then(|r| r.cseq().ok())
                        .map(|cs| cs.seq)
                });
            if matches_rseq && rack.method == Method::Invite && expected_inv_cseq == Some(rack.cseq)
            {
                if c.pending_reliable_1xx
                    .as_ref()
                    .is_some_and(|p| p.rseq == rack.rseq)
                {
                    c.pending_reliable_1xx = None;
                }
                if let Ok(Some(contact)) = request.contact() {
                    c.remote_target = contact.uri;
                }
                true
            } else {
                false
            }
        });

        if !valid_rack {
            self.send_simple_server_response(
                &tx_id,
                &request,
                481,
                "Call/Transaction Does Not Exist",
                now,
            );
            return;
        }

        if let Ok(mut resp) = request.create_response(200, "OK") {
            resp.headers.set(
                "Contact",
                NameAddr::new(self.config.contact_uri()).to_string(),
            );
            let dialog_tag = self.calls.get(&call_id).map(|c| c.local_tag.clone());
            self.send_uas_response(&tx_id, resp, dialog_tag.as_deref(), now);
        }
    }

    fn on_inbound_refer(&mut self, tx_id: TransactionId, request: SipRequest, now: Instant) {
        let call_id = match self.check_in_dialog_request(&request) {
            InDialogCheck::Valid(cid) => cid,
            InDialogCheck::OutOfOrder500 => {
                self.send_simple_server_response(
                    &tx_id,
                    &request,
                    500,
                    "Server Internal Error",
                    now,
                );
                return;
            }
            InDialogCheck::NotFound481 => {
                self.send_simple_server_response(
                    &tx_id,
                    &request,
                    481,
                    "Call/Transaction Does Not Exist",
                    now,
                );
                return;
            }
        };

        let Some(refer_to) = request.headers.get("Refer-To").and_then(|raw| {
            NameAddr::parse(raw)
                .map(|a| a.uri)
                .or_else(|_| SipUri::parse(raw))
                .ok()
        }) else {
            self.send_simple_server_response(&tx_id, &request, 400, "Invalid Refer-To", now);
            return;
        };

        let referred_by = request
            .headers
            .get("Referred-By")
            .and_then(|raw| NameAddr::parse(raw).ok());
        let replaces = refer_to
            .headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case("replaces"))
            .and_then(|(_, val)| ReplacesHeader::parse(val).ok());

        if let Ok(mut resp) = request.create_response(202, "Accepted") {
            resp.headers.set(
                "Contact",
                NameAddr::new(self.config.contact_uri()).to_string(),
            );
            let dialog_tag = self.calls.get(&call_id).map(|c| c.local_tag.clone());
            self.send_uas_response(&tx_id, resp, dialog_tag.as_deref(), now);
        }

        // RFC 3515 §2.4.5: immediately send initial NOTIFY (100 Trying, active) for implicit REFER subscription.
        let _ = self.notify_refer_status(&call_id, 100, "Trying", false, now);

        self.pending_events
            .push_back(UaEvent::CallTransferRequested {
                call_id,
                refer_to,
                referred_by,
                replaces,
            });
    }

    fn on_inbound_notify(&mut self, tx_id: TransactionId, request: SipRequest, now: Instant) {
        let event_pkg = request
            .headers
            .get("Event")
            .and_then(|v| v.split(';').next())
            .map(|v| v.trim().to_ascii_lowercase())
            .unwrap_or_default();

        if event_pkg == MWI_EVENT_PACKAGE {
            self.handle_inbound_mwi_notify(&tx_id, &request, now);
            return;
        }
        if event_pkg == BLF_EVENT_PACKAGE {
            self.handle_inbound_blf_notify(&tx_id, &request, BlfSubKind::Dialog, now);
            return;
        }
        if event_pkg == PRESENCE_EVENT_PACKAGE
            && (self.config.blf_presence_enabled
                || self.blf_sessions.values().any(|s| s.presence.is_some()))
        {
            self.handle_inbound_blf_notify(&tx_id, &request, BlfSubKind::Presence, now);
            return;
        }

        let is_refer = event_pkg.starts_with("refer")
            || (event_pkg.is_empty()
                && request
                    .headers
                    .get("Content-Type")
                    .is_some_and(|ct| ct.to_ascii_lowercase().contains("sipfrag")));

        if !is_refer {
            if let Ok(mut resp) = request.create_response(489, "Bad Event") {
                resp.headers.set("Allow-Events", self.allow_events_header());
                self.send_uas_response(&tx_id, resp, None, now);
            }
            return;
        }

        let call_id = match self.check_in_dialog_request(&request) {
            InDialogCheck::Valid(cid) => cid,
            InDialogCheck::OutOfOrder500 => {
                self.send_simple_server_response(
                    &tx_id,
                    &request,
                    500,
                    "Server Internal Error",
                    now,
                );
                return;
            }
            InDialogCheck::NotFound481 => {
                self.send_simple_server_response(
                    &tx_id,
                    &request,
                    481,
                    "Call/Transaction Does Not Exist",
                    now,
                );
                return;
            }
        };

        self.send_simple_server_response(&tx_id, &request, 200, "OK", now);

        let (status_code, reason) = parse_sipfrag_status(&request.body);
        let terminated = request
            .headers
            .get("Subscription-State")
            .is_some_and(|s| s.to_ascii_lowercase().contains("terminated"));
        self.pending_events.push_back(UaEvent::TransferNotify {
            call_id,
            status_code,
            reason,
            terminated,
        });
    }

    fn handle_inbound_mwi_notify(
        &mut self,
        tx_id: &TransactionId,
        request: &SipRequest,
        now: Instant,
    ) {
        if self.config.mwi_mode == MwiMode::Disabled {
            if let Ok(mut resp) = request.create_response(489, "Bad Event") {
                resp.headers.set("Allow-Events", self.allow_events_header());
                self.send_uas_response(tx_id, resp, None, now);
            }
            return;
        }

        let (Ok(call_id), Ok(to), Ok(cseq)) = (
            request.call_id().map(str::to_string),
            request.to(),
            request.cseq(),
        ) else {
            self.send_simple_server_response(tx_id, request, 400, "Bad Request", now);
            return;
        };
        let from_tag = request.from().ok().and_then(|f| f.tag);

        let is_solicited_mwi = match to.tag.as_deref() {
            Some(tt) => {
                let remote_matches = match (&self.mwi_session.remote_tag, &from_tag) {
                    (Some(expected), Some(actual)) => expected == actual,
                    (None, _) => true,
                    (Some(_), None) => false,
                };
                if call_id == self.mwi_session.call_id
                    && tt == self.mwi_session.local_tag
                    && remote_matches
                {
                    if let Some(prev) = self.mwi_session.remote_cseq {
                        if cseq.seq <= prev {
                            self.send_simple_server_response(
                                tx_id,
                                request,
                                500,
                                "Server Internal Error",
                                now,
                            );
                            return;
                        }
                    }
                    self.mwi_session.remote_cseq = Some(cseq.seq);
                    if self.mwi_session.remote_tag.is_none() {
                        self.mwi_session.remote_tag = from_tag;
                    }
                    if let Ok(Some(contact)) = request.contact() {
                        self.mwi_session.remote_target = Some(contact.uri);
                    }
                    true
                } else {
                    self.send_simple_server_response(
                        tx_id,
                        request,
                        481,
                        "Call/Transaction Does Not Exist",
                        now,
                    );
                    return;
                }
            }
            None => {
                // RFC 3842 unsolicited out-of-dialog NOTIFY from PBX/registrar.
                if self.config.mwi_mode == MwiMode::Auto
                    && self.mwi_session.remote_tag.is_none()
                    && self.mwi_session.active_tx.is_none()
                {
                    self.mwi_session.passive_unsolicited_latched = true;
                    self.mwi_session.subscribe_due_at = None;
                }
                false
            }
        };

        let media_type = request
            .headers
            .get("Content-Type")
            .and_then(|v| v.split(';').next())
            .map(|v| v.trim().to_ascii_lowercase())
            .unwrap_or_default();

        let summary_opt = if request.body.is_empty() {
            None
        } else {
            if !media_type.is_empty() && media_type != MWI_CONTENT_TYPE {
                self.send_simple_server_response(
                    tx_id,
                    request,
                    415,
                    "Unsupported Media Type",
                    now,
                );
                return;
            }
            match MessageSummary::parse(&request.body) {
                Ok(parsed) => Some(parsed),
                Err(_) => {
                    self.send_simple_server_response(tx_id, request, 400, "Bad MWI Body", now);
                    return;
                }
            }
        };

        if let Ok(mut resp) = request.create_response(200, "OK") {
            resp.headers.set("Allow-Events", self.allow_events_header());
            let dialog_tag = is_solicited_mwi.then(|| self.mwi_session.local_tag.clone());
            self.send_uas_response(tx_id, resp, dialog_tag.as_deref(), now);
        }

        if is_solicited_mwi {
            if let Some(sub_state) = request.headers.get("Subscription-State") {
                let (state_tok, expires_opt, reason_opt) = parse_subscription_state(sub_state);
                match state_tok.as_str() {
                    "active" | "pending" => {
                        if let Some(exp) = expires_opt.filter(|&e| e > 0) {
                            if matches!(self.config.mwi_mode, MwiMode::Solicited | MwiMode::Auto)
                                && !self.mwi_session.passive_unsolicited_latched
                            {
                                let refresh_secs = ((u64::from(exp)) * 4 / 5).max(1);
                                self.mwi_session.subscribe_due_at =
                                    Some(now + Duration::from_secs(refresh_secs));
                            }
                        }
                    }
                    "terminated" => {
                        let cid = self.next_call_id();
                        let tag = self.next_tag();
                        let rejected_or_missing =
                            matches!(reason_opt.as_deref(), Some("rejected") | Some("noresource"));
                        self.mwi_session.reset_dialog(cid, tag);
                        if rejected_or_missing && self.config.mwi_mode == MwiMode::Auto {
                            self.mwi_session.passive_unsolicited_latched = true;
                        } else if !rejected_or_missing
                            && matches!(self.config.mwi_mode, MwiMode::Solicited | MwiMode::Auto)
                            && matches!(self.reg_state, RegistrationState::Registered { .. })
                        {
                            self.mwi_session.subscribe_due_at = Some(now + Duration::from_secs(5));
                        }
                    }
                    _ => {}
                }
            }
        }

        if let Some(summary) = summary_opt {
            if self.mwi_session.last_summary.as_ref() != Some(&summary) {
                self.mwi_session.last_summary = Some(summary.clone());
                self.pending_events
                    .push_back(UaEvent::MessageSummaryUpdated(summary));
            }
        }
    }

    fn handle_inbound_blf_notify(
        &mut self,
        tx_id: &TransactionId,
        request: &SipRequest,
        kind: BlfSubKind,
        now: Instant,
    ) {
        let (Ok(call_id), Ok(to), Ok(cseq)) = (
            request.call_id().map(str::to_string),
            request.to(),
            request.cseq(),
        ) else {
            self.send_simple_server_response(tx_id, request, 400, "Bad Request", now);
            return;
        };
        let from_tag = request.from().ok().and_then(|f| f.tag);
        let Some(to_tag) = to.tag.as_deref() else {
            self.send_simple_server_response(
                tx_id,
                request,
                481,
                "Call/Transaction Does Not Exist",
                now,
            );
            return;
        };

        let matched_key = self
            .blf_sessions
            .iter()
            .find(|(_, s)| {
                let Some(leg) = s.leg(kind) else {
                    return false;
                };
                let remote_matches = match (&leg.remote_tag, &from_tag) {
                    (Some(expected), Some(actual)) => expected == actual,
                    (None, _) => true,
                    (Some(_), None) => false,
                };
                leg.call_id == call_id && leg.local_tag == to_tag && remote_matches
            })
            .map(|(k, _)| k.clone());

        let Some(key) = matched_key else {
            self.send_simple_server_response(
                tx_id,
                request,
                481,
                "Call/Transaction Does Not Exist",
                now,
            );
            return;
        };

        let mut local_tag_for_resp = String::new();
        if let Some(leg) = self
            .blf_sessions
            .get_mut(&key)
            .and_then(|s| s.leg_mut(kind))
        {
            if let Some(prev) = leg.remote_cseq {
                if cseq.seq <= prev {
                    self.send_simple_server_response(
                        tx_id,
                        request,
                        500,
                        "Server Internal Error",
                        now,
                    );
                    return;
                }
            }
            leg.remote_cseq = Some(cseq.seq);
            if leg.remote_tag.is_none() {
                leg.remote_tag = from_tag;
            }
            if let Ok(Some(contact)) = request.contact() {
                leg.remote_target = Some(contact.uri);
            }
            leg.error_backoff_step = 0;
            leg.halted_until_reregister = false;
            local_tag_for_resp = leg.local_tag.clone();
        }

        let media_type = request
            .headers
            .get("Content-Type")
            .and_then(|v| v.split(';').next())
            .map(|v| v.trim().to_ascii_lowercase())
            .unwrap_or_default();

        enum ParsedNotifyBody {
            Empty,
            Dialog(DialogInfoDocument),
            Presence(PidfDocument),
        }

        let parsed = if request.body.is_empty() {
            ParsedNotifyBody::Empty
        } else {
            match kind {
                BlfSubKind::Dialog => {
                    if !media_type.is_empty() && media_type != BLF_CONTENT_TYPE {
                        self.send_simple_server_response(
                            tx_id,
                            request,
                            415,
                            "Unsupported Media Type",
                            now,
                        );
                        return;
                    }
                    match DialogInfoDocument::parse(&request.body) {
                        Ok(doc) => ParsedNotifyBody::Dialog(doc),
                        Err(_) => {
                            self.send_simple_server_response(
                                tx_id,
                                request,
                                400,
                                "Bad Dialog-Info Body",
                                now,
                            );
                            return;
                        }
                    }
                }
                BlfSubKind::Presence => {
                    let allowed_ct = media_type.is_empty()
                        || media_type == PIDF_CONTENT_TYPE
                        || media_type == XPIDF_CONTENT_TYPE
                        || media_type == "text/xml"
                        || media_type == "application/xml";
                    if !allowed_ct {
                        self.send_simple_server_response(
                            tx_id,
                            request,
                            415,
                            "Unsupported Media Type",
                            now,
                        );
                        return;
                    }
                    match PidfDocument::parse(&request.body) {
                        Ok(doc) => ParsedNotifyBody::Presence(doc),
                        Err(_) => {
                            self.send_simple_server_response(
                                tx_id,
                                request,
                                400,
                                "Bad PIDF Body",
                                now,
                            );
                            return;
                        }
                    }
                }
            }
        };

        if let Ok(mut resp) = request.create_response(200, "OK") {
            resp.headers.set("Allow-Events", self.allow_events_header());
            self.send_uas_response(tx_id, resp, Some(local_tag_for_resp.as_str()), now);
        }

        let sub_state_info = request
            .headers
            .get("Subscription-State")
            .map(parse_subscription_state);
        let is_terminated = sub_state_info
            .as_ref()
            .is_some_and(|(tok, _, _)| tok == "terminated");

        let mut should_publish = false;
        if let Some(session) = self.blf_sessions.get_mut(&key) {
            if !session.unsubscribing {
                match (kind, parsed) {
                    (BlfSubKind::Dialog, ParsedNotifyBody::Dialog(doc)) => {
                        let apply_doc = match doc.state {
                            DialogInfoState::Full => {
                                session.last_version = Some(doc.version);
                                session.dialogs = doc.dialogs;
                                true
                            }
                            DialogInfoState::Partial => {
                                if session.last_version.is_some_and(|prev| doc.version <= prev) {
                                    false
                                } else {
                                    session.last_version = Some(doc.version);
                                    for entry in doc.dialogs {
                                        if !entry.id.is_empty() {
                                            if let Some(existing) = session
                                                .dialogs
                                                .iter_mut()
                                                .find(|d| d.id == entry.id)
                                            {
                                                *existing = entry;
                                                continue;
                                            }
                                        }
                                        if session.dialogs.len() < MAX_DIALOG_ENTRIES {
                                            session.dialogs.push(entry);
                                        }
                                    }
                                    true
                                }
                            }
                        };
                        if apply_doc {
                            session.dialog_outcome = DialogLegOutcome::Active;
                            should_publish = true;
                        }
                    }
                    (BlfSubKind::Dialog, ParsedNotifyBody::Empty) if !is_terminated => {
                        session.dialog_outcome = DialogLegOutcome::Active;
                        should_publish = true;
                    }
                    (BlfSubKind::Presence, ParsedNotifyBody::Presence(doc)) => {
                        session.presence_outcome = match doc.basic {
                            Some(PresenceBasicState::Closed) => {
                                PresenceLegOutcome::Closed { note: doc.note }
                            }
                            Some(PresenceBasicState::Open) => PresenceLegOutcome::Open {
                                dnd: doc.is_dnd(),
                                busy_fallback: matches!(
                                    doc.activity,
                                    Some(PresenceActivity::OnThePhone | PresenceActivity::Busy)
                                ),
                                note: doc.note,
                            },
                            None => PresenceLegOutcome::Unknown,
                        };
                        should_publish = true;
                    }
                    (BlfSubKind::Presence, ParsedNotifyBody::Empty) if !is_terminated => {
                        session.presence_outcome = PresenceLegOutcome::Unknown;
                    }
                    _ => {}
                }
            }
        }

        if should_publish {
            self.publish_blf_snapshot_if_changed(&key);
            if kind == BlfSubKind::Dialog {
                if let Some(session) = self.blf_sessions.get_mut(&key) {
                    // Prune terminated entries after emitting snapshot so partial updates stay bounded.
                    session
                        .dialogs
                        .retain(|d| d.state != BlfDialogState::Terminated);
                }
            }
        }

        if let Some((state_tok, expires_opt, reason_opt)) = sub_state_info {
            let is_unsub = self.blf_sessions.get(&key).is_some_and(|s| s.unsubscribing);
            match state_tok.as_str() {
                "active" | "pending" if !is_unsub => {
                    if let Some(exp) = expires_opt.filter(|&e| e > 0) {
                        let refresh_secs = ((u64::from(exp)) * 4 / 5).max(1);
                        if let Some(leg) = self
                            .blf_sessions
                            .get_mut(&key)
                            .and_then(|s| s.leg_mut(kind))
                        {
                            leg.subscribe_due_at = Some(now + Duration::from_secs(refresh_secs));
                        }
                    }
                }
                "terminated" => {
                    let cid = self.next_call_id();
                    let tag = self.next_tag();
                    let mut remove_session = false;
                    if let Some(session) = self.blf_sessions.get_mut(&key) {
                        if let Some(leg) = session.leg_mut(kind) {
                            if let Some(old_tx) = leg.active_tx.take() {
                                self.tx_to_blf.remove(&old_tx);
                            }
                            leg.reset_dialog(cid, tag);
                        }
                        if is_unsub {
                            remove_session = !session.has_active_leg_or_tx();
                        } else {
                            let registered =
                                matches!(self.reg_state, RegistrationState::Registered { .. });
                            match reason_opt.as_deref() {
                                Some("rejected") => {
                                    if let Some(leg) = session.leg_mut(kind) {
                                        leg.halted_until_reregister = true;
                                        leg.subscribe_due_at = None;
                                    }
                                    match kind {
                                        BlfSubKind::Dialog => {
                                            session.dialog_outcome =
                                                DialogLegOutcome::Unavailable {
                                                    detail: "Subscription rejected by PBX"
                                                        .to_string(),
                                                };
                                            session.dialogs.clear();
                                        }
                                        BlfSubKind::Presence => {
                                            session.presence_outcome =
                                                PresenceLegOutcome::Unavailable {
                                                    detail: "Subscription rejected by PBX"
                                                        .to_string(),
                                                };
                                        }
                                    }
                                }
                                Some("noresource") => {
                                    if let Some(leg) = session.leg_mut(kind) {
                                        if registered {
                                            let delay = blf_backoff_delay(leg.error_backoff_step);
                                            leg.error_backoff_step =
                                                leg.error_backoff_step.saturating_add(1);
                                            leg.subscribe_due_at = Some(now + delay);
                                        }
                                    }
                                    match kind {
                                        BlfSubKind::Dialog => {
                                            session.dialog_outcome =
                                                DialogLegOutcome::Unavailable {
                                                    detail: "Extension hint not found on PBX"
                                                        .to_string(),
                                                };
                                            session.dialogs.clear();
                                        }
                                        BlfSubKind::Presence => {
                                            session.presence_outcome =
                                                PresenceLegOutcome::Unavailable {
                                                    detail: "Extension hint not found on PBX"
                                                        .to_string(),
                                                };
                                        }
                                    }
                                }
                                Some("giveup") | Some("probation") => {
                                    if let Some(leg) = session.leg_mut(kind) {
                                        if registered {
                                            let delay = blf_backoff_delay(leg.error_backoff_step);
                                            leg.error_backoff_step =
                                                leg.error_backoff_step.saturating_add(1);
                                            leg.subscribe_due_at = Some(now + delay);
                                        }
                                    }
                                }
                                _ => {
                                    if registered {
                                        if let Some(leg) = session.leg_mut(kind) {
                                            leg.subscribe_due_at =
                                                Some(now + Duration::from_secs(5));
                                        }
                                    }
                                }
                            }
                        }
                    }
                    if remove_session {
                        self.remove_blf_session(&key);
                    } else if !is_unsub {
                        self.publish_blf_snapshot_if_changed(&key);
                    }
                }
                _ => {}
            }
        }
    }

    fn on_inbound_message(&mut self, tx_id: TransactionId, request: SipRequest, now: Instant) {
        if !self.config.messaging_enabled {
            if let Ok(mut resp) = request.create_response(405, "Method Not Allowed") {
                resp.headers
                    .set("Allow", self.config.allow_methods_header());
                self.send_uas_response(&tx_id, resp, None, now);
            }
            return;
        }

        let (Ok(from), Ok(to)) = (request.from(), request.to()) else {
            self.send_simple_server_response(&tx_id, &request, 400, "Bad Request", now);
            return;
        };

        let raw_ct = request
            .headers
            .get("Content-Type")
            .map(str::trim)
            .filter(|v| !v.is_empty());
        let (is_supported_ct, effective_ct) = match raw_ct {
            Some(ct) => {
                let media_type = ct.split(';').next().unwrap_or("").trim();
                (
                    media_type.eq_ignore_ascii_case("text/plain"),
                    ct.to_string(),
                )
            }
            None => (
                request.body.is_empty(),
                DEFAULT_MESSAGE_CONTENT_TYPE.to_string(),
            ),
        };
        if !is_supported_ct {
            if let Ok(mut resp) = request.create_response(415, "Unsupported Media Type") {
                resp.headers.set("Accept", "text/plain");
                resp.headers
                    .set("Allow", self.config.allow_methods_header());
                self.send_uas_response(&tx_id, resp, None, now);
            }
            return;
        }

        let matched_call = request.call_id().ok().and_then(|cid| {
            let call = self.calls.get(cid)?;
            // Standard out-of-dialog RFC 3428 MESSAGE has no To-tag.
            let to_tag = to.tag.as_deref()?;
            if call.local_tag != to_tag {
                return None;
            }
            Some((cid.to_string(), call.local_tag.clone()))
        });
        let (matched_call_id, dialog_tag) = match matched_call {
            Some((cid, ltag)) => (Some(cid), Some(ltag)),
            None => (None, None),
        };

        // Respond 200 OK immediately so retransmissions are absorbed by the NIST cache.
        if let Ok(mut resp) = request.create_response(200, "OK") {
            resp.headers
                .set("Allow", self.config.allow_methods_header());
            self.send_uas_response(&tx_id, resp, dialog_tag.as_deref(), now);
        }

        // Lossy UTF-8 decode prevents losing messages from legacy non-UTF-8 PBX scripts.
        let body = String::from_utf8_lossy(&request.body).into_owned();
        self.pending_events.push_back(UaEvent::MessageReceived {
            from,
            to,
            content_type: effective_ct,
            body,
            call_id: matched_call_id,
        });
    }

    fn handle_message_final(
        &mut self,
        tx_id: &TransactionId,
        mut task: OutboundMessageTask,
        response: SipResponse,
        now: Instant,
    ) {
        let code = response.status_code;
        if code == 401 || code == 407 {
            let attempts = task.auth.attempts_for(code);
            if let Ok((_hdr_name, hdr_val, stale)) =
                self.compute_auth_header(&response, &Method::Message, &task.target_uri.to_string())
            {
                let can_retry = attempts == 0 || (stale && attempts < MAX_STALE_AUTH_RETRIES);
                if can_retry {
                    task.auth.record_retry(code, hdr_val);
                    task.cseq = task.cseq.saturating_add(1);
                    let target_key = task.target_key.clone();
                    let msg_id = task.message_id.clone();
                    // Keep the UDP per-target slot occupied across Digest auth retry.
                    match self.start_message_task(task, now) {
                        Ok(()) => return,
                        Err(err) => {
                            if self.udp_msg_in_flight.get(&target_key) == Some(tx_id) {
                                self.udp_msg_in_flight.remove(&target_key);
                            }
                            self.pending_events.push_back(UaEvent::MessageStatus {
                                message_id: msg_id,
                                status: MessageDeliveryStatus::Failed,
                                status_code: Some(code),
                                reason: err.to_string(),
                            });
                            self.pump_next_udp_message(&target_key, now);
                            return;
                        }
                    }
                }
            }
        }

        let target_key = task.target_key.clone();
        if self.udp_msg_in_flight.get(&target_key) == Some(tx_id) {
            self.udp_msg_in_flight.remove(&target_key);
        }
        let status = match code {
            200 => MessageDeliveryStatus::Delivered,
            201..=299 => MessageDeliveryStatus::Accepted,
            _ => MessageDeliveryStatus::Failed,
        };
        self.pending_events.push_back(UaEvent::MessageStatus {
            message_id: task.message_id,
            status,
            status_code: Some(code),
            reason: response.reason_phrase,
        });
        self.pump_next_udp_message(&target_key, now);
    }

    fn on_inbound_info(&mut self, tx_id: TransactionId, request: SipRequest, now: Instant) {
        let call_id = match self.check_in_dialog_request(&request) {
            InDialogCheck::Valid(cid) => cid,
            InDialogCheck::OutOfOrder500 => {
                self.send_simple_server_response(
                    &tx_id,
                    &request,
                    500,
                    "Server Internal Error",
                    now,
                );
                return;
            }
            InDialogCheck::NotFound481 => {
                self.send_simple_server_response(
                    &tx_id,
                    &request,
                    481,
                    "Call/Transaction Does Not Exist",
                    now,
                );
                return;
            }
        };

        let media_type = request
            .headers
            .get("Content-Type")
            .and_then(|v| v.split(';').next())
            .map(|v| v.trim().to_ascii_lowercase())
            .unwrap_or_default();

        if media_type != "application/dtmf-relay" && media_type != "application/dtmf" {
            self.send_simple_server_response(&tx_id, &request, 415, "Unsupported Media Type", now);
            return;
        }

        let Some((digit, duration_ms)) = parse_sip_info_dtmf(&request.body, &media_type) else {
            self.send_simple_server_response(&tx_id, &request, 400, "Bad DTMF Payload", now);
            return;
        };

        self.send_simple_server_response(&tx_id, &request, 200, "OK", now);
        self.pending_events.push_back(UaEvent::DtmfReceived {
            call_id,
            digit,
            duration_ms,
        });
    }

    fn on_ack_for_2xx(&mut self, ack: SipRequest, now: Instant) {
        let Ok(cid) = ack.call_id().map(str::to_string) else {
            return;
        };
        let ack_cseq = ack.cseq().ok().map(|c| c.seq);
        let ack_to_tag = ack.to().ok().and_then(|t| t.tag);
        let completed_kind = if let Some(call) = self.calls.get_mut(&cid) {
            let expected_cseq = call
                .awaiting_ack
                .as_ref()
                .and_then(|p| p.response.cseq().ok().map(|c| c.seq));
            let to_ok = ack_to_tag.as_deref() == Some(call.local_tag.as_str());
            if to_ok && expected_cseq.is_some() && ack_cseq == expected_cseq {
                call.awaiting_ack = None;
                call.awaiting_ack_sdp.take()
            } else {
                None
            }
        } else {
            None
        };

        let Some(ack_kind) = completed_kind else {
            return;
        };

        struct DelayedAckSdpOutcome {
            local_sdp: SdpSession,
            remote_sdp: SdpSession,
            negotiated_codecs: Vec<RtpCodec>,
            prev_remote_hold: bool,
            new_remote_hold: bool,
            local_hold: bool,
        }

        // Complete RFC 3261 §13.2.1 delayed offer negotiation using the SDP answer in ACK.
        let sdp_result: Result<DelayedAckSdpOutcome, ()> = (|| {
            let remote_sdp = parse_optional_sdp(&ack.body).ok_or(())?;
            if remote_sdp.audio_port == 0 {
                return Err(());
            }
            let local_sdp = self
                .calls
                .get(&cid)
                .and_then(|c| c.local_sdp.clone())
                .ok_or(())?;
            let effective_srtp = self
                .config
                .effective_srtp_mode()
                .unwrap_or(SrtpMode::Disabled);
            let srtp = resolve_outbound_answer_srtp(&local_sdp, &remote_sdp, effective_srtp)
                .map_err(|_| ())?;
            let has_common_audio = remote_sdp.codecs.iter().any(|ac| {
                !ac.is_comfort_noise()
                    && !ac.encoding_name.eq_ignore_ascii_case("telephone-event")
                    && local_sdp.codecs.iter().any(|lc| {
                        lc.encoding_name.eq_ignore_ascii_case(&ac.encoding_name)
                            && lc.clock_rate == ac.clock_rate
                    })
            });
            if !has_common_audio {
                return Err(());
            }
            let negotiated = intersect_answer_codecs(&local_sdp, &remote_sdp);
            let Some(call) = self.calls.get_mut(&cid) else {
                return Err(());
            };
            if let Some(NegotiatedSrtp::Sdes {
                suite,
                local_key_salt,
                ..
            }) = &srtp
            {
                if let Some(ans_c) = remote_sdp.crypto.first() {
                    call.local_crypto =
                        vec![SdesCryptoAttr::new(ans_c.tag, *suite, *local_key_salt)];
                }
            }
            let prev_remote_hold = call.remote_hold;
            let new_remote_hold = is_remote_hold(remote_sdp.direction);
            call.negotiated_srtp = srtp;
            call.remote_sdp = Some(remote_sdp.clone());
            call.remote_hold = new_remote_hold;
            call.negotiated_codecs = negotiated.clone();
            Ok(DelayedAckSdpOutcome {
                local_sdp,
                remote_sdp,
                negotiated_codecs: negotiated,
                prev_remote_hold,
                new_remote_hold,
                local_hold: call.local_hold,
            })
        })();

        match sdp_result {
            Ok(DelayedAckSdpOutcome {
                local_sdp,
                remote_sdp,
                negotiated_codecs,
                prev_remote_hold,
                new_remote_hold,
                local_hold,
            }) => match ack_kind {
                PendingAckSdpKind::InitialInvite => {
                    self.pending_events.push_back(UaEvent::CallEstablished {
                        call_id: cid.clone(),
                        local_sdp,
                        remote_sdp,
                        negotiated_codecs,
                    });
                    if new_remote_hold {
                        self.pending_events.push_back(UaEvent::CallHoldChanged {
                            call_id: cid,
                            local_hold,
                            remote_hold: new_remote_hold,
                        });
                    }
                }
                PendingAckSdpKind::ReInvite => {
                    self.pending_events.push_back(UaEvent::CallMediaUpdated {
                        call_id: cid.clone(),
                        local_sdp,
                        remote_sdp,
                        negotiated_codecs,
                    });
                    if new_remote_hold != prev_remote_hold {
                        self.pending_events.push_back(UaEvent::CallHoldChanged {
                            call_id: cid,
                            local_hold,
                            remote_hold: new_remote_hold,
                        });
                    }
                }
            },
            Err(()) => {
                let reason = ReasonHeader::sip(488, "Not Acceptable Here");
                let _ = self.send_bye_for_call_with_reason(&cid, None, Some(reason.clone()), now);
                self.terminate_call_with_reason(
                    &cid,
                    Some(488),
                    "Invalid or missing SDP answer in ACK".to_string(),
                    Some(reason),
                );
            }
        }
    }

    fn on_client_provisional(&mut self, tx_id: TransactionId, response: SipResponse, now: Instant) {
        let Some((call_id, kind)) = self.tx_to_call.get(&tx_id).cloned() else {
            return;
        };
        if !matches!(kind, CallTxKind::Invite) {
            return;
        }
        let mut prack_params: Option<(u32, u32)> = None;
        {
            let Some(call) = self.calls.get_mut(&call_id) else {
                return;
            };
            if call.active_invite_tx.as_ref() != Some(&tx_id) {
                return;
            }
            call.received_provisional = true;

            if let Ok(to) = response.to() {
                if let Some(tag) = to.tag {
                    call.remote_tag = Some(tag);
                }
            }
            if call.route_set.is_empty() {
                let routes = extract_record_routes(&response.headers, true);
                if !routes.is_empty() {
                    call.route_set = routes;
                }
            }
            if let Ok(Some(contact)) = response.contact() {
                call.remote_target = contact.uri;
            }

            if response.status_code > 100 {
                let early_sdp = parse_optional_sdp(&response.body);
                if call.state == CallState::Calling {
                    call.state = CallState::Ringing;
                }
                if let Some(ref sdp) = early_sdp {
                    call.remote_sdp = Some(sdp.clone());
                    call.remote_hold = is_remote_hold(sdp.direction);
                    let effective_srtp = self
                        .config
                        .effective_srtp_mode()
                        .unwrap_or(SrtpMode::Disabled);
                    if let Some(ref local_sdp) = call.local_sdp {
                        call.negotiated_codecs = intersect_answer_codecs(local_sdp, sdp);
                        if let Ok(srtp) =
                            resolve_outbound_answer_srtp(local_sdp, sdp, effective_srtp)
                        {
                            if let Some(NegotiatedSrtp::Sdes {
                                suite,
                                local_key_salt,
                                ..
                            }) = &srtp
                            {
                                if let Some(ans_c) = sdp.crypto.first() {
                                    call.local_crypto = vec![SdesCryptoAttr::new(
                                        ans_c.tag,
                                        *suite,
                                        *local_key_salt,
                                    )];
                                }
                            }
                            call.negotiated_srtp = srtp;
                        }
                    } else if let Ok((_, negotiated, srtp)) = negotiate_offer_answer_with_srtp(
                        sdp,
                        &self.config.supported_codecs,
                        &self.config.local_host,
                        call.local_rtp_port,
                        effective_srtp,
                        &call.local_crypto,
                    ) {
                        call.negotiated_codecs = negotiated;
                        call.negotiated_srtp = srtp;
                    }
                }

                // RFC 3262 §4: auto-acknowledge reliable 1xx responses carrying RSeq (with To-tag).
                if call.remote_tag.is_some() {
                    if let Some(rseq) = response
                        .headers
                        .get("RSeq")
                        .and_then(|v| v.trim().parse::<u32>().ok())
                    {
                        if rseq > call.last_remote_rseq.unwrap_or(0) {
                            call.last_remote_rseq = Some(rseq);
                            let inv_cseq = response.cseq().map(|c| c.seq).unwrap_or(1);
                            prack_params = Some((rseq, inv_cseq));
                        }
                    }
                }

                self.pending_events.push_back(UaEvent::CallRinging {
                    call_id: call_id.clone(),
                    status_code: response.status_code,
                    early_sdp,
                });
            }
        }

        if let Some((rseq, inv_cseq)) = prack_params {
            if let Err(err) = self.send_prack_for_call(&call_id, rseq, inv_cseq, now) {
                self.pending_events
                    .push_back(UaEvent::ProtocolWarning(err.to_string()));
            }
        }

        // Send deferred CANCEL as soon as any 1xx provisional response arrives (RFC 3261 §9.1).
        if self.calls.get(&call_id).is_some_and(|c| c.pending_cancel) {
            let reason = self
                .calls
                .get_mut(&call_id)
                .and_then(|c| c.pending_cancel_reason.take());
            if let Err(err) = self.send_cancel_for_call_with_reason(&call_id, reason, now) {
                self.pending_events
                    .push_back(UaEvent::ProtocolWarning(err.to_string()));
            }
        }
    }

    fn send_prack_for_call(
        &mut self,
        call_id: &str,
        rseq: u32,
        invite_cseq: u32,
        now: Instant,
    ) -> Result<(), SipError> {
        let branch = self.next_branch();
        let req = {
            let call = self
                .calls
                .get_mut(call_id)
                .ok_or_else(|| SipError::TransactionError(format!("unknown call {call_id}")))?;
            call.local_cseq += 1;

            let mut req = SipRequest::new(Method::Prack, call.remote_target.clone());
            req.headers.add(
                "Via",
                Via::new(
                    self.config.transport.via_proto(),
                    format!("{}:{}", self.config.local_host, self.config.local_sip_port),
                    branch,
                )
                .to_string(),
            );
            for route in &call.route_set {
                req.headers
                    .add("Route", NameAddr::new(route.clone()).to_string());
            }
            req.headers.set(
                "From",
                call.local_name_addr(self.config.display_name.as_deref())
                    .to_string(),
            );
            req.headers.set("To", call.remote_name_addr().to_string());
            req.headers.set("Call-ID", call.call_id.clone());
            req.headers.set(
                "CSeq",
                CSeq::new(call.local_cseq, Method::Prack).to_string(),
            );
            req.headers.set(
                "RAck",
                RAck::new(rseq, invite_cseq, Method::Invite).to_string(),
            );
            req.headers.set("Max-Forwards", "70");
            req.headers.set(
                "Contact",
                NameAddr::new(self.config.contact_uri()).to_string(),
            );
            req
        };

        let tx_id = self.transactions.start_client_transaction(req, now)?;
        self.tx_to_call
            .insert(tx_id, (call_id.to_string(), CallTxKind::Prack));
        Ok(())
    }

    fn on_client_final(&mut self, tx_id: TransactionId, response: SipResponse, now: Instant) {
        if self.reg_session.active_tx.as_ref() == Some(&tx_id) {
            self.handle_register_final(response, now);
            return;
        }
        if self.mwi_session.active_tx.as_ref() == Some(&tx_id) {
            self.handle_mwi_subscribe_final(response, now);
            return;
        }
        if let Some((blf_key, sub_kind)) = self.tx_to_blf.remove(&tx_id) {
            self.handle_blf_subscribe_final(&blf_key, sub_kind, response, now);
            return;
        }
        if let Some(task) = self.active_msg_txs.remove(&tx_id) {
            self.handle_message_final(&tx_id, task, response, now);
            return;
        }

        let Some((call_id, kind)) = self.tx_to_call.remove(&tx_id) else {
            return;
        };

        match kind {
            CallTxKind::Invite | CallTxKind::ReInvite => {
                self.handle_invite_final(
                    &call_id,
                    &tx_id,
                    matches!(kind, CallTxKind::ReInvite),
                    response,
                    now,
                );
            }
            CallTxKind::Cancel => {
                self.handle_cancel_final(&call_id, response, now);
            }
            CallTxKind::Prack | CallTxKind::Notify => {}
            CallTxKind::Update => {
                self.handle_update_final(&call_id, &tx_id, response, now);
            }
            CallTxKind::Refer => {
                self.handle_refer_final(&call_id, response, now);
            }
            CallTxKind::Info => {
                self.handle_info_final(&call_id, response, now);
            }
            CallTxKind::Bye => {
                self.handle_bye_final(&call_id, &tx_id, response, now);
            }
        }
    }

    fn handle_register_final(&mut self, response: SipResponse, now: Instant) {
        self.reg_session.active_tx = None;
        let code = response.status_code;

        if (200..300).contains(&code) {
            if self.reg_session.pending_expires == 0 {
                self.reg_session.auth.reset();
                self.reg_session.interval_too_brief_retried = false;
                let mwi_cid = self.next_call_id();
                let mwi_tag = self.next_tag();
                self.mwi_session.reset_dialog(mwi_cid, mwi_tag);
                self.reset_all_blf_dialogs(true);
                self.set_registration_state(RegistrationState::Unregistered);
                return;
            }
            let local_contact = self.config.contact_uri();
            let expires = extract_register_expires(&response, &local_contact)
                .unwrap_or(self.reg_session.pending_expires);
            if expires == 0 {
                self.reg_session.auth.reset();
                self.reg_session.interval_too_brief_retried = false;
                let mwi_cid = self.next_call_id();
                let mwi_tag = self.next_tag();
                self.mwi_session.reset_dialog(mwi_cid, mwi_tag);
                self.reset_all_blf_dialogs(true);
                self.set_registration_state(RegistrationState::Unregistered);
                return;
            }
            let refresh_secs = ((expires as u64) * 4 / 5).max(1);
            let refresh_at = now + Duration::from_secs(refresh_secs);
            let expires_at = now + Duration::from_secs(expires as u64);
            self.reg_session.auth.reset();
            self.reg_session.interval_too_brief_retried = false;
            let was_registered = matches!(self.reg_state, RegistrationState::Registered { .. });
            self.set_registration_state(RegistrationState::Registered {
                expires_secs: expires,
                refresh_at,
                expires_at,
            });
            if self.mwi_session.remote_tag.is_none()
                && self.mwi_session.active_tx.is_none()
                && !self.mwi_session.passive_unsolicited_latched
                && self.mwi_session.subscribe_due_at.is_none()
            {
                match self.config.mwi_mode {
                    MwiMode::Solicited => {
                        let exp = self.config.mwi_expires_secs.max(MIN_MWI_EXPIRES_SECS);
                        let _ = self.start_mwi_subscribe(exp, AuthAction::Reset, now);
                    }
                    MwiMode::Auto => {
                        self.mwi_session.subscribe_due_at = Some(now + MWI_AUTO_SUBSCRIBE_DELAY);
                    }
                    MwiMode::Disabled | MwiMode::UnsolicitedOnly => {}
                }
            }
            let blf_keys = self.blf_order.clone();
            for key in blf_keys {
                if !was_registered {
                    // Fresh registration: clear ACL/unsupported halts so changes on PBX are picked up once.
                    if let Some(s) = self.blf_sessions.get_mut(&key) {
                        if !s.unsubscribing {
                            if s.dialog.halted_until_reregister {
                                s.dialog.halted_until_reregister = false;
                                s.dialog.error_backoff_step = 0;
                                s.dialog_outcome = DialogLegOutcome::Pending;
                            }
                            if let Some(pres) = &mut s.presence {
                                if pres.halted_until_reregister {
                                    pres.halted_until_reregister = false;
                                    pres.error_backoff_step = 0;
                                    s.presence_outcome = PresenceLegOutcome::Unknown;
                                }
                            }
                        }
                    }
                }
                self.start_blf_legs_if_ready(&key, now);
            }
            return;
        }

        if code == 423
            && self.reg_session.pending_expires > 0
            && !self.reg_session.interval_too_brief_retried
        {
            if let Some(min_exp) = response
                .headers
                .get("Min-Expires")
                .and_then(|v| v.split(';').next()?.trim().parse::<u32>().ok())
                .filter(|v| *v > 0)
            {
                self.reg_session.interval_too_brief_retried = true;
                self.reg_session.auth.reset_attempts();
                let clamped_exp = min_exp.min(86_400);
                if let Err(err) =
                    self.start_register_with_expires(clamped_exp, AuthAction::Keep, now)
                {
                    self.set_registration_state(RegistrationState::Failed {
                        status_code: Some(code),
                        reason: err.to_string(),
                    });
                }
                return;
            }
        }

        if code == 401 || code == 407 {
            let attempts = self.reg_session.auth.attempts_for(code);
            if let Ok((_hdr_name, hdr_val, stale)) = self.compute_auth_header(
                &response,
                &Method::Register,
                &self.config.registrar_uri.to_string(),
            ) {
                let can_retry = attempts == 0 || (stale && attempts < MAX_STALE_AUTH_RETRIES);
                if can_retry {
                    let exp = self.reg_session.pending_expires;
                    if let Err(err) =
                        self.start_register_with_expires(exp, AuthAction::Retry(code, hdr_val), now)
                    {
                        self.set_registration_state(RegistrationState::Failed {
                            status_code: Some(code),
                            reason: err.to_string(),
                        });
                    }
                    return;
                }
            }
        }

        self.set_registration_state(RegistrationState::Failed {
            status_code: Some(code),
            reason: response.reason_phrase,
        });
    }

    fn handle_mwi_subscribe_final(&mut self, response: SipResponse, now: Instant) {
        self.mwi_session.active_tx = None;
        let code = response.status_code;

        if (200..300).contains(&code) {
            self.mwi_session.auth.reset();
            self.mwi_session.interval_too_brief_retried = false;

            let expires = response
                .headers
                .get("Expires")
                .and_then(|v| v.split(';').next()?.trim().parse::<u32>().ok())
                .unwrap_or(self.mwi_session.pending_expires);
            if self.mwi_session.pending_expires == 0 || expires == 0 {
                let mwi_cid = self.next_call_id();
                let mwi_tag = self.next_tag();
                self.mwi_session.reset_dialog(mwi_cid, mwi_tag);
                return;
            }

            if self.mwi_session.remote_tag.is_none() {
                if let Ok(to) = response.to() {
                    if let Some(tag) = to.tag {
                        self.mwi_session.remote_tag = Some(tag);
                    }
                }
                let routes = extract_record_routes(&response.headers, true);
                if !routes.is_empty() {
                    self.mwi_session.route_set = routes;
                }
            }
            if let Ok(Some(contact)) = response.contact() {
                self.mwi_session.remote_target = Some(contact.uri);
            }
            if matches!(self.config.mwi_mode, MwiMode::Solicited | MwiMode::Auto)
                && !self.mwi_session.passive_unsolicited_latched
            {
                let refresh_secs = ((u64::from(expires)) * 4 / 5).max(1);
                self.mwi_session.subscribe_due_at = Some(now + Duration::from_secs(refresh_secs));
            }
            return;
        }

        if code == 423
            && self.mwi_session.pending_expires > 0
            && !self.mwi_session.interval_too_brief_retried
        {
            if let Some(min_exp) = response
                .headers
                .get("Min-Expires")
                .and_then(|v| v.split(';').next()?.trim().parse::<u32>().ok())
                .filter(|v| *v > 0)
            {
                self.mwi_session.interval_too_brief_retried = true;
                self.mwi_session.auth.reset_attempts();
                let clamped_exp = min_exp.min(86_400);
                if self
                    .start_mwi_subscribe(clamped_exp, AuthAction::Keep, now)
                    .is_ok()
                {
                    return;
                }
            }
        }

        if (code == 401 || code == 407) && self.mwi_session.pending_expires > 0 {
            let attempts = self.mwi_session.auth.attempts_for(code);
            let digest_uri = if self.mwi_session.remote_tag.is_some() {
                self.mwi_session
                    .remote_target
                    .clone()
                    .unwrap_or_else(|| self.mwi_target_uri())
            } else {
                self.mwi_target_uri()
            };
            if let Ok((_hdr_name, hdr_val, stale)) =
                self.compute_auth_header(&response, &Method::Subscribe, &digest_uri.to_string())
            {
                let can_retry = attempts == 0 || (stale && attempts < MAX_STALE_AUTH_RETRIES);
                if can_retry {
                    let exp = self.mwi_session.pending_expires;
                    if self
                        .start_mwi_subscribe(exp, AuthAction::Retry(code, hdr_val), now)
                        .is_ok()
                    {
                        return;
                    }
                }
            }
        }

        // In hybrid Auto mode, silently fall back to passive unsolicited NOTIFY if PBX does not support MWI SUBSCRIBE.
        if self.config.mwi_mode == MwiMode::Auto && matches!(code, 404 | 405 | 489 | 501) {
            let mwi_cid = self.next_call_id();
            let mwi_tag = self.next_tag();
            self.mwi_session.reset_dialog(mwi_cid, mwi_tag);
            self.mwi_session.passive_unsolicited_latched = true;
            return;
        }

        if self.mwi_session.pending_expires == 0 {
            let mwi_cid = self.next_call_id();
            let mwi_tag = self.next_tag();
            self.mwi_session.reset_dialog(mwi_cid, mwi_tag);
            return;
        }

        // Refresh failure (e.g., 481 Subscription Does Not Exist after server restart): rebuild dialog cleanly.
        let mwi_cid = self.next_call_id();
        let mwi_tag = self.next_tag();
        self.mwi_session.reset_dialog(mwi_cid, mwi_tag);
        if matches!(self.config.mwi_mode, MwiMode::Solicited | MwiMode::Auto)
            && matches!(self.reg_state, RegistrationState::Registered { .. })
        {
            self.mwi_session.subscribe_due_at = Some(now + Duration::from_secs(10));
        }
    }

    fn handle_blf_subscribe_final(
        &mut self,
        key: &str,
        kind: BlfSubKind,
        response: SipResponse,
        now: Instant,
    ) {
        let Some((pending_expires, unsubscribing, has_remote_tag, too_brief_retried)) =
            self.blf_sessions.get_mut(key).and_then(|s| {
                let unsub = s.unsubscribing;
                s.leg_mut(kind).map(|leg| {
                    leg.active_tx = None;
                    (
                        leg.pending_expires,
                        unsub,
                        leg.remote_tag.is_some(),
                        leg.interval_too_brief_retried,
                    )
                })
            })
        else {
            return;
        };

        let code = response.status_code;

        if (200..300).contains(&code) {
            let expires = response
                .headers
                .get("Expires")
                .and_then(|v| v.split(';').next()?.trim().parse::<u32>().ok())
                .unwrap_or(pending_expires);
            if pending_expires == 0 || expires == 0 || unsubscribing {
                let cid = self.next_call_id();
                let ltag = self.next_tag();
                let mut remove_session = false;
                if let Some(s) = self.blf_sessions.get_mut(key) {
                    if let Some(leg) = s.leg_mut(kind) {
                        leg.reset_dialog(cid, ltag);
                    }
                    if unsubscribing {
                        remove_session = !s.has_active_leg_or_tx();
                    } else if kind == BlfSubKind::Dialog {
                        s.dialog_outcome = DialogLegOutcome::OfflineTransient;
                    }
                }
                if remove_session {
                    self.remove_blf_session(key);
                } else if !unsubscribing {
                    self.publish_blf_snapshot_if_changed(key);
                }
                return;
            }

            if let Some(s) = self.blf_sessions.get_mut(key) {
                if let Some(leg) = s.leg_mut(kind) {
                    leg.auth.reset();
                    leg.interval_too_brief_retried = false;
                    leg.error_backoff_step = 0;
                    leg.halted_until_reregister = false;
                    if leg.remote_tag.is_none() {
                        if let Ok(to) = response.to() {
                            if let Some(tag) = to.tag {
                                leg.remote_tag = Some(tag);
                            }
                        }
                        let routes = extract_record_routes(&response.headers, true);
                        if !routes.is_empty() {
                            leg.route_set = routes;
                        }
                    }
                    if let Ok(Some(contact)) = response.contact() {
                        leg.remote_target = Some(contact.uri);
                    }
                    let refresh_secs = ((u64::from(expires)) * 4 / 5).max(1);
                    leg.subscribe_due_at = Some(now + Duration::from_secs(refresh_secs));
                }
            }
            return;
        }

        if code == 423 && pending_expires > 0 && !too_brief_retried {
            if let Some(min_exp) = response
                .headers
                .get("Min-Expires")
                .and_then(|v| v.split(';').next()?.trim().parse::<u32>().ok())
                .filter(|v| *v > 0)
            {
                if let Some(leg) = self.blf_sessions.get_mut(key).and_then(|s| s.leg_mut(kind)) {
                    leg.interval_too_brief_retried = true;
                    leg.auth.reset_attempts();
                }
                let clamped_exp = min_exp.clamp(MIN_BLF_EXPIRES_SECS, 86_400);
                if self
                    .start_blf_subscribe(key, kind, clamped_exp, AuthAction::Keep, now)
                    .is_ok()
                {
                    return;
                }
            }
        }

        if (code == 401 || code == 407) && pending_expires > 0 {
            let auth_req = self.blf_sessions.get(key).and_then(|s| {
                s.leg(kind).map(|leg| {
                    let attempts = leg.auth.attempts_for(code);
                    let digest_uri = Self::blf_request_uri(&s.target_uri, leg);
                    (attempts, digest_uri)
                })
            });
            if let Some((attempts, digest_uri)) = auth_req {
                let can_retry_after_compute = self
                    .compute_auth_header(&response, &Method::Subscribe, &digest_uri.to_string())
                    .ok()
                    .and_then(|(_hdr_name, hdr_val, stale)| {
                        let ok = attempts == 0 || (stale && attempts < MAX_STALE_AUTH_RETRIES);
                        ok.then_some(hdr_val)
                    });
                if let Some(hdr_val) = can_retry_after_compute {
                    if self
                        .start_blf_subscribe(
                            key,
                            kind,
                            pending_expires,
                            AuthAction::Retry(code, hdr_val),
                            now,
                        )
                        .is_ok()
                    {
                        return;
                    }
                }
            }
        }

        if pending_expires == 0 || unsubscribing {
            let cid = self.next_call_id();
            let ltag = self.next_tag();
            let mut remove_session = false;
            if let Some(s) = self.blf_sessions.get_mut(key) {
                if let Some(leg) = s.leg_mut(kind) {
                    leg.reset_dialog(cid, ltag);
                }
                if unsubscribing {
                    remove_session = !s.has_active_leg_or_tx();
                }
            }
            if remove_session {
                self.remove_blf_session(key);
            }
            return;
        }

        let _ = has_remote_tag;
        let detail = format!("{code} {}", response.reason_phrase.trim())
            .trim()
            .to_string();
        let registered = matches!(self.reg_state, RegistrationState::Registered { .. });
        let cid = self.next_call_id();
        let ltag = self.next_tag();
        if let Some(s) = self.blf_sessions.get_mut(key) {
            if let Some(leg) = s.leg_mut(kind) {
                leg.reset_dialog(cid, ltag);
            }
            match code {
                // Unsupported event package / method: halt leg until next fresh registration.
                489 | 501 | 405 => {
                    if let Some(leg) = s.leg_mut(kind) {
                        leg.halted_until_reregister = true;
                        leg.subscribe_due_at = None;
                    }
                    match kind {
                        BlfSubKind::Dialog => {
                            s.dialog_outcome = DialogLegOutcome::Unsupported { detail };
                            s.dialogs.clear();
                        }
                        BlfSubKind::Presence => {
                            s.presence_outcome = PresenceLegOutcome::Unsupported { detail };
                        }
                    }
                }
                // ACL denied by PBX (`allow_subscribe=no` or policy): halt leg until next fresh registration.
                403 | 603 => {
                    if let Some(leg) = s.leg_mut(kind) {
                        leg.halted_until_reregister = true;
                        leg.subscribe_due_at = None;
                    }
                    match kind {
                        BlfSubKind::Dialog => {
                            s.dialog_outcome = DialogLegOutcome::Unavailable { detail };
                            s.dialogs.clear();
                        }
                        BlfSubKind::Presence => {
                            s.presence_outcome = PresenceLegOutcome::Unavailable { detail };
                        }
                    }
                }
                // Missing hint in subscriber's `subscribe_context`: exponential backoff so PBX logs stay clean.
                404 | 410 | 604 => {
                    if let Some(leg) = s.leg_mut(kind) {
                        if registered {
                            let delay = blf_backoff_delay(leg.error_backoff_step);
                            leg.error_backoff_step = leg.error_backoff_step.saturating_add(1);
                            leg.subscribe_due_at = Some(now + delay);
                        }
                    }
                    match kind {
                        BlfSubKind::Dialog => {
                            s.dialog_outcome = DialogLegOutcome::Unavailable { detail };
                            s.dialogs.clear();
                        }
                        BlfSubKind::Presence => {
                            s.presence_outcome = PresenceLegOutcome::Unavailable { detail };
                        }
                    }
                }
                // Transient error (408, 480, 481, 5xx, etc.): exponential backoff.
                _ => {
                    if let Some(leg) = s.leg_mut(kind) {
                        if registered {
                            let delay = blf_backoff_delay(leg.error_backoff_step);
                            leg.error_backoff_step = leg.error_backoff_step.saturating_add(1);
                            leg.subscribe_due_at = Some(now + delay);
                        }
                    }
                    match kind {
                        BlfSubKind::Dialog => {
                            s.dialog_outcome = DialogLegOutcome::OfflineTransient;
                            s.dialogs.clear();
                        }
                        BlfSubKind::Presence => {
                            s.presence_outcome = PresenceLegOutcome::OfflineTransient;
                        }
                    }
                }
            }
        }
        self.publish_blf_snapshot_if_changed(key);
    }

    fn handle_invite_final(
        &mut self,
        call_id: &str,
        tx_id: &TransactionId,
        is_reinvite: bool,
        response: SipResponse,
        now: Instant,
    ) {
        let Some(existing_active_tx) = self
            .calls
            .get(call_id)
            .and_then(|c| c.active_invite_tx.clone())
        else {
            return;
        };
        if &existing_active_tx != tx_id {
            return;
        }

        let code = response.status_code;
        if (200..300).contains(&code) {
            let mut cancelling_race = false;
            let mut established_payload = None;
            let mut hold_change_payload = None;

            if let Some(call) = self.calls.get_mut(call_id) {
                call.active_invite_tx = None;
                call.active_invite_req = None;
                call.pending_cancel = false;
                call.pending_cancel_reason = None;
                call.cancel_deadline = None;
                call.cancel_2xx_received = false;
                call.bye_deadline = None;
                call.pending_reinvite_rollback = None;
                call.pending_glare_retry = None;
                call.glare_attempts = 0;
                call.session_timer_retries = 0;

                if let Ok(to) = response.to() {
                    if let Some(tag) = to.tag {
                        call.remote_tag = Some(tag);
                    }
                }
                if !is_reinvite {
                    call.route_set = extract_record_routes(&response.headers, true);
                }
                if let Ok(Some(contact)) = response.contact() {
                    call.remote_target = contact.uri;
                }

                let cseq_num = response.cseq().map(|c| c.seq).unwrap_or(call.local_cseq);

                if call.state == CallState::Cancelling {
                    cancelling_race = true;
                } else if let Some(remote_sdp) = parse_optional_sdp(&response.body) {
                    if let Some(local_sdp) = call.local_sdp.clone() {
                        let effective_srtp = self
                            .config
                            .effective_srtp_mode()
                            .unwrap_or(SrtpMode::Disabled);
                        match resolve_outbound_answer_srtp(&local_sdp, &remote_sdp, effective_srtp)
                        {
                            Ok(srtp) => {
                                if let Some(NegotiatedSrtp::Sdes {
                                    suite,
                                    local_key_salt,
                                    ..
                                }) = &srtp
                                {
                                    if let Some(ans_c) = remote_sdp.crypto.first() {
                                        call.local_crypto = vec![SdesCryptoAttr::new(
                                            ans_c.tag,
                                            *suite,
                                            *local_key_salt,
                                        )];
                                    }
                                }
                                call.negotiated_srtp = srtp;
                                let negotiated = intersect_answer_codecs(&local_sdp, &remote_sdp);
                                let prev_remote_hold = call.remote_hold;
                                let new_remote_hold = is_remote_hold(remote_sdp.direction);
                                call.remote_sdp = Some(remote_sdp.clone());
                                call.remote_hold = new_remote_hold;
                                call.negotiated_codecs = negotiated.clone();
                                call.state = CallState::Established;
                                established_payload = Some((local_sdp, remote_sdp, negotiated));
                                if (is_reinvite && new_remote_hold != prev_remote_hold)
                                    || (!is_reinvite && new_remote_hold)
                                {
                                    hold_change_payload = Some((call.local_hold, new_remote_hold));
                                }
                            }
                            Err(err) => {
                                self.pending_events
                                    .push_back(UaEvent::ProtocolWarning(err.to_string()));
                                cancelling_race = true;
                            }
                        }
                    }
                } else if is_reinvite {
                    call.state = CallState::Established;
                    if let (Some(local_sdp), Some(remote_sdp)) =
                        (call.local_sdp.clone(), call.remote_sdp.clone())
                    {
                        established_payload =
                            Some((local_sdp, remote_sdp, call.negotiated_codecs.clone()));
                    }
                } else if let (Some(local_sdp), Some(remote_sdp)) =
                    (call.local_sdp.clone(), call.remote_sdp.clone())
                {
                    // Bodyless 200 OK after early media answer (e.g. reliable 183 + PRACK).
                    let effective_srtp = self
                        .config
                        .effective_srtp_mode()
                        .unwrap_or(SrtpMode::Disabled);
                    if effective_srtp == SrtpMode::SdesRequired && call.negotiated_srtp.is_none() {
                        self.pending_events.push_back(UaEvent::ProtocolWarning(
                            "bodyless 200 OK to INVITE lacked required SDES SRTP negotiation"
                                .to_string(),
                        ));
                        cancelling_race = true;
                    } else {
                        call.state = CallState::Established;
                        established_payload =
                            Some((local_sdp, remote_sdp, call.negotiated_codecs.clone()));
                    }
                } else {
                    // Initial INVITE received 200 OK without any SDP answer in dialog or 18x.
                    self.pending_events.push_back(UaEvent::ProtocolWarning(
                        "200 OK to INVITE missing SDP answer".to_string(),
                    ));
                    cancelling_race = true;
                }

                let ack_snapshot = call.clone();
                let ack = self.build_ack_for_2xx(&ack_snapshot, cseq_num);
                if let Some(call_mut) = self.calls.get_mut(call_id) {
                    call_mut.last_ack_for_2xx = Some(ack.clone());
                    call_mut.invite_auth.reset();
                }
                let _ = self.transactions.send_ack_for_2xx(ack);
            }

            if !cancelling_race {
                self.apply_uac_session_timer_from_response(call_id, &response, now);
            }

            if cancelling_race {
                // RFC 3261 §15: 200 OK arrived before CANCEL took effect -> ACK then immediately BYE.
                let _ = self.send_bye_for_call(call_id, None, now);
                return;
            }

            if let Some((local_sdp, remote_sdp, negotiated_codecs)) = established_payload {
                if is_reinvite {
                    self.pending_events.push_back(UaEvent::CallMediaUpdated {
                        call_id: call_id.to_string(),
                        local_sdp,
                        remote_sdp,
                        negotiated_codecs,
                    });
                } else {
                    self.pending_events.push_back(UaEvent::CallEstablished {
                        call_id: call_id.to_string(),
                        local_sdp,
                        remote_sdp,
                        negotiated_codecs,
                    });
                }
            }
            if let Some((local_hold, remote_hold)) = hold_change_payload {
                self.pending_events.push_back(UaEvent::CallHoldChanged {
                    call_id: call_id.to_string(),
                    local_hold,
                    remote_hold,
                });
            }
            return;
        }

        // RFC 4028 §6: handle 422 Session Interval Too Small by bumping Session-Expires >= Min-SE and retrying.
        if code == 422 {
            let can_retry = self.calls.get(call_id).is_some_and(|c| {
                c.session_timer_retries < MAX_SESSION_TIMER_RETRIES && !c.pending_cancel
            });
            if can_retry {
                let cur_min_se = self
                    .calls
                    .get(call_id)
                    .map_or(self.config.min_se_secs, |c| c.min_se_secs);
                let remote_min_se = response
                    .headers
                    .get("Min-SE")
                    .and_then(|v| v.split(';').next()?.trim().parse::<u32>().ok())
                    .unwrap_or_else(|| cur_min_se.max(1800));
                let new_se = remote_min_se.max(cur_min_se).max(90);
                let branch = self.next_branch();
                let config_ref = &self.config;
                let next_req = if let Some(call) = self.calls.get_mut(call_id) {
                    call.min_se_secs = call.min_se_secs.max(new_se);
                    call.session_expires_secs = Some(new_se);
                    call.session_timer_retries = call.session_timer_retries.saturating_add(1);
                    call.invite_auth.reset_attempts();
                    call.local_cseq += 1;
                    call.received_provisional = false;
                    call.local_sdp.clone().map(|sdp| {
                        if is_reinvite {
                            Self::build_in_dialog_invite(config_ref, call, &branch, &sdp)
                        } else {
                            Self::build_invite_request(config_ref, call, &branch, &sdp)
                        }
                    })
                } else {
                    None
                };
                if let Some(req) = next_req {
                    if let Ok(new_tx) = self.transactions.start_client_transaction(req.clone(), now)
                    {
                        if let Some(call) = self.calls.get_mut(call_id) {
                            call.active_invite_tx = Some(new_tx.clone());
                            call.active_invite_req = Some(req);
                        }
                        self.tx_to_call.insert(
                            new_tx,
                            (
                                call_id.to_string(),
                                if is_reinvite {
                                    CallTxKind::ReInvite
                                } else {
                                    CallTxKind::Invite
                                },
                            ),
                        );
                        return;
                    }
                }
            }
        }

        if code == 401 || code == 407 {
            let retry_state = self.calls.get(call_id).and_then(|c| {
                if !c.pending_cancel && c.state != CallState::Cancelling {
                    let target_uri = if is_reinvite {
                        c.remote_target.to_string()
                    } else {
                        c.remote_uri.to_string()
                    };
                    Some((c.invite_auth.attempts_for(code), target_uri))
                } else {
                    None
                }
            });
            if let Some((attempts, target_uri)) = retry_state {
                if let Ok((_hdr_name, hdr_val, stale)) =
                    self.compute_auth_header(&response, &Method::Invite, &target_uri)
                {
                    let can_retry = attempts == 0 || (stale && attempts < MAX_STALE_AUTH_RETRIES);
                    if can_retry {
                        let branch = self.next_branch();
                        let config_ref = &self.config;
                        let next_req = if let Some(call) = self.calls.get_mut(call_id) {
                            call.invite_auth.record_retry(code, hdr_val);
                            call.local_cseq += 1;
                            call.received_provisional = false;
                            call.local_sdp.clone().map(|sdp| {
                                if is_reinvite {
                                    Self::build_in_dialog_invite(config_ref, call, &branch, &sdp)
                                } else {
                                    Self::build_invite_request(config_ref, call, &branch, &sdp)
                                }
                            })
                        } else {
                            None
                        };
                        if let Some(req) = next_req {
                            if let Ok(new_tx) =
                                self.transactions.start_client_transaction(req.clone(), now)
                            {
                                if let Some(call) = self.calls.get_mut(call_id) {
                                    call.active_invite_tx = Some(new_tx.clone());
                                    call.active_invite_req = Some(req);
                                }
                                self.tx_to_call.insert(
                                    new_tx,
                                    (
                                        call_id.to_string(),
                                        if is_reinvite {
                                            CallTxKind::ReInvite
                                        } else {
                                            CallTxKind::Invite
                                        },
                                    ),
                                );
                                return;
                            }
                        }
                    }
                }
            }
        }

        if is_reinvite && code == 491 {
            // RFC 3261 §14.1: retry re-INVITE after backoff (2.1-4.0s Call-ID owner, 0.1-2.0s non-owner).
            let seq_seed = self.id_counter;
            let eff_seed = effective_instance_seed(&self.config);
            let scheduled = if let Some(call) = self.calls.get_mut(call_id) {
                if call.glare_attempts < MAX_GLARE_RETRIES && !call.pending_cancel {
                    let desired_local_hold = call.local_hold;
                    let ip = call.local_sdp.as_ref().map_or_else(
                        || self.config.local_host.clone(),
                        |s| s.connection_ip.clone(),
                    );
                    let rtp_port = call.local_rtp_port;
                    let cseq_val = u64::from(call.local_cseq);
                    call.active_invite_tx = None;
                    call.active_invite_req = None;
                    call.state = CallState::Established;
                    if let Some(rb) = call.pending_reinvite_rollback.take() {
                        call.local_sdp = rb.prev_local_sdp;
                        call.sdp_version = rb.prev_sdp_version;
                        call.local_hold = rb.prev_local_hold;
                        call.local_rtp_port = rb.prev_local_rtp_port;
                    }
                    let h = splitmix64(
                        eff_seed
                            ^ seq_seed.wrapping_mul(0x9e37_79b9_7f4a_7c15)
                            ^ cseq_val.wrapping_mul(0xbf58_476d_1ce4_e5b9),
                    );
                    let delay_ms = if call.direction == CallDirection::Outbound {
                        2100 + (h % 1901)
                    } else {
                        100 + (h % 1901)
                    };
                    call.glare_attempts = call.glare_attempts.saturating_add(1);
                    call.pending_glare_retry = Some(PendingGlareRetry {
                        due_at: now + Duration::from_millis(delay_ms),
                        ip,
                        rtp_port,
                        desired_local_hold,
                        attempts: call.glare_attempts,
                    });
                    true
                } else {
                    false
                }
            } else {
                false
            };
            if scheduled {
                return;
            }
        }

        if is_reinvite {
            // Re-INVITE rejection does not tear down an established dialog (RFC 3261 §14.1).
            if let Some(call) = self.calls.get_mut(call_id) {
                call.pending_glare_retry = None;
                call.glare_attempts = 0;
            }
            self.rollback_reinvite(call_id);
            self.pending_events
                .push_back(UaEvent::ProtocolWarning(format!(
                    "re-INVITE rejected with {code} {}",
                    response.reason_phrase
                )));
            return;
        }

        let reason_header = extract_reason_header(&response.headers);
        self.terminate_call_with_reason(call_id, Some(code), response.reason_phrase, reason_header);
    }

    fn handle_cancel_final(&mut self, call_id: &str, response: SipResponse, now: Instant) {
        if !self
            .calls
            .get(call_id)
            .is_some_and(|c| c.state == CallState::Cancelling)
        {
            return;
        }
        let code = response.status_code;
        let grace = self.cancel_grace_duration();

        if (200..300).contains(&code) {
            if let Some(call) = self.calls.get_mut(call_id) {
                call.cancel_2xx_received = true;
                let short_dl = now + grace;
                call.cancel_deadline = Some(match call.cancel_deadline {
                    Some(existing) => existing.min(short_dl),
                    None => short_dl,
                });
            }
        } else if code == 481 || code == 408 {
            let has_remote_tag = if let Some(call) = self.calls.get_mut(call_id) {
                if let Some(inv_tx) = call.active_invite_tx.take() {
                    self.transactions.abort_client_transaction(&inv_tx);
                }
                call.active_invite_req = None;
                call.cancel_deadline = None;
                call.cancel_2xx_received = false;
                call.remote_tag.is_some()
            } else {
                return;
            };
            if has_remote_tag {
                // Early/confirmed dialog tag already known (e.g. from 180/183): escalate to BYE so
                // a peer that already answered (lost 200 OK) does not stay off-hook.
                let _ = self.send_bye_for_call(call_id, None, now);
                if let Some(call) = self.calls.get_mut(call_id) {
                    call.bye_deadline = Some(now + grace);
                }
            } else {
                self.terminate_call_with_reason(
                    call_id,
                    Some(487),
                    "Request Terminated".to_string(),
                    None,
                );
            }
        }
    }

    fn handle_update_final(
        &mut self,
        call_id: &str,
        tx_id: &TransactionId,
        response: SipResponse,
        now: Instant,
    ) {
        let is_active = self
            .calls
            .get(call_id)
            .is_some_and(|c| c.active_update_tx.as_ref() == Some(tx_id));
        if !is_active {
            return;
        }

        let code = response.status_code;
        if (200..300).contains(&code) {
            let mut media_payload = None;
            let mut hold_payload = None;

            if let Some(call) = self.calls.get_mut(call_id) {
                let had_sdp = call
                    .active_update_req
                    .as_ref()
                    .is_some_and(|r| !r.body.is_empty());
                call.active_update_tx = None;
                call.active_update_req = None;
                call.update_auth.reset();
                call.session_timer_retries = 0;

                if let Ok(Some(contact)) = response.contact() {
                    call.remote_target = contact.uri;
                }
                if had_sdp {
                    if let (Some(local_sdp), Some(remote_sdp)) =
                        (call.local_sdp.clone(), parse_optional_sdp(&response.body))
                    {
                        let effective_srtp = self
                            .config
                            .effective_srtp_mode()
                            .unwrap_or(SrtpMode::Disabled);
                        if let Ok(srtp) =
                            resolve_outbound_answer_srtp(&local_sdp, &remote_sdp, effective_srtp)
                        {
                            call.negotiated_srtp = srtp;
                        }
                        let negotiated = intersect_answer_codecs(&local_sdp, &remote_sdp);
                        let prev_remote_hold = call.remote_hold;
                        let new_remote_hold = is_remote_hold(remote_sdp.direction);
                        call.remote_sdp = Some(remote_sdp.clone());
                        call.remote_hold = new_remote_hold;
                        call.negotiated_codecs = negotiated.clone();
                        if new_remote_hold != prev_remote_hold {
                            hold_payload = Some((call.local_hold, new_remote_hold));
                        }
                        media_payload = Some((local_sdp, remote_sdp, negotiated));
                    }
                }
            }

            self.apply_uac_session_timer_from_response(call_id, &response, now);
            if let Some((local_sdp, remote_sdp, negotiated_codecs)) = media_payload {
                self.pending_events.push_back(UaEvent::CallMediaUpdated {
                    call_id: call_id.to_string(),
                    local_sdp,
                    remote_sdp,
                    negotiated_codecs,
                });
            }
            if let Some((local_hold, remote_hold)) = hold_payload {
                self.pending_events.push_back(UaEvent::CallHoldChanged {
                    call_id: call_id.to_string(),
                    local_hold,
                    remote_hold,
                });
            }
            return;
        }

        if code == 422 {
            let can_retry = self
                .calls
                .get(call_id)
                .is_some_and(|c| c.session_timer_retries < MAX_SESSION_TIMER_RETRIES);
            if can_retry {
                let cur_min_se = self
                    .calls
                    .get(call_id)
                    .map_or(self.config.min_se_secs, |c| c.min_se_secs);
                let remote_min_se = response
                    .headers
                    .get("Min-SE")
                    .and_then(|v| v.split(';').next()?.trim().parse::<u32>().ok())
                    .unwrap_or_else(|| cur_min_se.max(1800));
                let new_se = remote_min_se.max(cur_min_se).max(90);
                let branch = self.next_branch();
                let config_ref = &self.config;
                let next_req = if let Some(call) = self.calls.get_mut(call_id) {
                    call.min_se_secs = call.min_se_secs.max(new_se);
                    call.session_expires_secs = Some(new_se);
                    call.session_timer_retries = call.session_timer_retries.saturating_add(1);
                    call.update_auth.reset_attempts();
                    call.local_cseq += 1;
                    let had_sdp = call
                        .active_update_req
                        .as_ref()
                        .is_some_and(|r| !r.body.is_empty());
                    let sdp_opt = if had_sdp {
                        call.local_sdp.clone()
                    } else {
                        None
                    };
                    Some(Self::build_in_dialog_update(
                        config_ref,
                        call,
                        &branch,
                        sdp_opt.as_ref(),
                    ))
                } else {
                    None
                };
                if let Some(req) = next_req {
                    if let Ok(new_tx) = self.transactions.start_client_transaction(req.clone(), now)
                    {
                        if let Some(call) = self.calls.get_mut(call_id) {
                            call.active_update_tx = Some(new_tx.clone());
                            call.active_update_req = Some(req);
                        }
                        self.tx_to_call
                            .insert(new_tx, (call_id.to_string(), CallTxKind::Update));
                        return;
                    }
                }
            }
        }

        if code == 401 || code == 407 {
            let retry_state = self.calls.get(call_id).map(|c| {
                (
                    c.update_auth.attempts_for(code),
                    c.remote_target.to_string(),
                )
            });
            if let Some((attempts, target_uri)) = retry_state {
                if let Ok((_hdr_name, hdr_val, stale)) =
                    self.compute_auth_header(&response, &Method::Update, &target_uri)
                {
                    let can_retry = attempts == 0 || (stale && attempts < MAX_STALE_AUTH_RETRIES);
                    if can_retry {
                        let branch = self.next_branch();
                        let config_ref = &self.config;
                        let next_req = if let Some(call) = self.calls.get_mut(call_id) {
                            call.update_auth.record_retry(code, hdr_val);
                            call.local_cseq += 1;
                            let had_sdp = call
                                .active_update_req
                                .as_ref()
                                .is_some_and(|r| !r.body.is_empty());
                            let sdp_opt = if had_sdp {
                                call.local_sdp.clone()
                            } else {
                                None
                            };
                            Some(Self::build_in_dialog_update(
                                config_ref,
                                call,
                                &branch,
                                sdp_opt.as_ref(),
                            ))
                        } else {
                            None
                        };
                        if let Some(req) = next_req {
                            if let Ok(new_tx) =
                                self.transactions.start_client_transaction(req.clone(), now)
                            {
                                if let Some(call) = self.calls.get_mut(call_id) {
                                    call.active_update_tx = Some(new_tx.clone());
                                    call.active_update_req = Some(req);
                                }
                                self.tx_to_call
                                    .insert(new_tx, (call_id.to_string(), CallTxKind::Update));
                                return;
                            }
                        }
                    }
                }
            }
        }

        let was_bodyless_refresh = self
            .calls
            .get(call_id)
            .and_then(|c| c.active_update_req.as_ref())
            .is_some_and(|r| r.body.is_empty());
        if let Some(call) = self.calls.get_mut(call_id) {
            call.active_update_tx = None;
            call.active_update_req = None;
        }
        // RFC 4028 §7.4 / §10: fall back from unsupported UPDATE session refresh to re-INVITE.
        if matches!(code, 405 | 501) && was_bodyless_refresh {
            let reinvite_args = self.calls.get(call_id).and_then(|c| {
                if c.state == CallState::Established {
                    let dir = if c.local_hold && c.remote_hold {
                        Direction::Inactive
                    } else if c.local_hold {
                        Direction::SendOnly
                    } else {
                        Direction::SendRecv
                    };
                    Some((self.config.local_host.clone(), c.local_rtp_port, dir))
                } else {
                    None
                }
            });
            if let Some((ip, rtp_port, dir)) = reinvite_args {
                if self
                    .send_reinvite_with_direction(call_id, &ip, rtp_port, dir, None, now)
                    .is_ok()
                {
                    return;
                }
            }
        }
        self.pending_events
            .push_back(UaEvent::ProtocolWarning(format!(
                "UPDATE rejected with {code} {}",
                response.reason_phrase
            )));
    }

    fn handle_refer_final(&mut self, call_id: &str, response: SipResponse, now: Instant) {
        let code = response.status_code;
        if (200..300).contains(&code) {
            if let Some(call) = self.calls.get_mut(call_id) {
                call.refer_auth.reset();
                call.active_refer_uri = None;
            }
            return;
        }

        if code == 401 || code == 407 {
            let retry_state = self.calls.get(call_id).and_then(|c| {
                c.active_refer_uri.clone().map(|ref_uri| {
                    (
                        c.refer_auth.attempts_for(code),
                        c.remote_target.to_string(),
                        ref_uri,
                    )
                })
            });
            if let Some((attempts, target_uri, ref_uri)) = retry_state {
                if let Ok((_hdr_name, hdr_val, stale)) =
                    self.compute_auth_header(&response, &Method::Refer, &target_uri)
                {
                    let can_retry = attempts == 0 || (stale && attempts < MAX_STALE_AUTH_RETRIES);
                    if can_retry
                        && self
                            .send_refer_with_auth(call_id, ref_uri, Some((code, hdr_val)), now)
                            .is_ok()
                    {
                        return;
                    }
                }
            }
        }

        if let Some(call) = self.calls.get_mut(call_id) {
            call.active_refer_uri = None;
        }
        self.pending_events
            .push_back(UaEvent::ProtocolWarning(format!(
                "REFER rejected with {code} {}",
                response.reason_phrase
            )));
    }

    fn handle_info_final(&mut self, call_id: &str, response: SipResponse, now: Instant) {
        let code = response.status_code;
        if (200..300).contains(&code) {
            if let Some(call) = self.calls.get_mut(call_id) {
                call.info_auth.reset();
                call.active_info_payload = None;
            }
            return;
        }

        if code == 401 || code == 407 {
            let retry_state = self.calls.get(call_id).and_then(|c| {
                c.active_info_payload.map(|(digit, dur)| {
                    (
                        c.info_auth.attempts_for(code),
                        c.remote_target.to_string(),
                        digit,
                        dur,
                    )
                })
            });
            if let Some((attempts, target_uri, digit, dur)) = retry_state {
                if let Ok((_hdr_name, hdr_val, stale)) =
                    self.compute_auth_header(&response, &Method::Info, &target_uri)
                {
                    let can_retry = attempts == 0 || (stale && attempts < MAX_STALE_AUTH_RETRIES);
                    if can_retry
                        && self
                            .send_info_dtmf_with_auth(
                                call_id,
                                digit,
                                dur,
                                Some((code, hdr_val)),
                                now,
                            )
                            .is_ok()
                    {
                        return;
                    }
                }
            }
        }

        if let Some(call) = self.calls.get_mut(call_id) {
            call.active_info_payload = None;
        }
        self.pending_events
            .push_back(UaEvent::ProtocolWarning(format!(
                "INFO rejected with {code} {}",
                response.reason_phrase
            )));
    }

    fn handle_bye_final(
        &mut self,
        call_id: &str,
        tx_id: &TransactionId,
        response: SipResponse,
        now: Instant,
    ) {
        let is_active_bye = self
            .calls
            .get(call_id)
            .is_some_and(|c| c.active_bye_tx.as_ref() == Some(tx_id));
        if !is_active_bye {
            return;
        }

        let code = response.status_code;
        if code == 401 || code == 407 {
            let retry_state = self
                .calls
                .get(call_id)
                .map(|c| (c.bye_auth.attempts_for(code), c.remote_target.to_string()));
            if let Some((attempts, target_uri)) = retry_state {
                if let Ok((_hdr_name, hdr_val, stale)) =
                    self.compute_auth_header(&response, &Method::Bye, &target_uri)
                {
                    let can_retry = attempts == 0 || (stale && attempts < MAX_STALE_AUTH_RETRIES);
                    if can_retry
                        && self
                            .send_bye_for_call(call_id, Some((code, hdr_val)), now)
                            .is_ok()
                    {
                        return;
                    }
                }
            }
        }

        let reason_header = extract_reason_header(&response.headers);
        self.terminate_call_with_reason(call_id, Some(code), response.reason_phrase, reason_header);
    }

    fn on_unmatched_2xx(&mut self, response: SipResponse, now: Instant) {
        let Ok(call_id) = response.call_id().map(str::to_string) else {
            return;
        };
        let Ok(cseq) = response.cseq() else {
            return;
        };
        if cseq.method != Method::Invite {
            return;
        }
        let resp_to_tag = response.to().ok().and_then(|t| t.tag);

        let mut bye_already_sent_for_dialog = false;
        if let Some(call) = self.calls.get(&call_id) {
            if resp_to_tag.is_some() && resp_to_tag == call.remote_tag {
                if let Some(ack) = &call.last_ack_for_2xx {
                    if ack.cseq().ok().map(|c| c.seq) == Some(cseq.seq) {
                        let _ = self.transactions.send_ack_for_2xx(ack.clone());
                    }
                    return;
                }
                if call.state == CallState::Terminating && call.active_bye_tx.is_some() {
                    bye_already_sent_for_dialog = true;
                }
            }
        }

        // RFC 3261 §13.2.2.4 / RFC 6026: Unmatched 2xx for a forked or late leg MUST be ACKed
        // with its own To-tag/Contact/Record-Route and immediately torn down with BYE.
        let (fallback_target, bye_cseq) = if let Some(call) = self.calls.get_mut(&call_id) {
            if bye_already_sent_for_dialog {
                (Some(call.remote_target.clone()), call.local_cseq)
            } else {
                call.local_cseq += 1;
                (
                    Some(call.remote_uri.clone()),
                    call.local_cseq.max(cseq.seq.saturating_add(1)),
                )
            }
        } else {
            (None, cseq.seq.saturating_add(1))
        };

        let target_uri = response
            .contact()
            .ok()
            .flatten()
            .map(|c| c.uri)
            .or(fallback_target)
            .or_else(|| response.to().ok().map(|t| t.uri));
        let Some(target_uri) = target_uri else {
            return;
        };

        let route_set = extract_record_routes(&response.headers, true);
        let ack_branch = self.next_branch();
        let mut ack = SipRequest::new(Method::Ack, target_uri.clone());
        ack.headers.add(
            "Via",
            Via::new(
                self.config.transport.via_proto(),
                format!("{}:{}", self.config.local_host, self.config.local_sip_port),
                ack_branch,
            )
            .to_string(),
        );
        for route in &route_set {
            ack.headers
                .add("Route", NameAddr::new(route.clone()).to_string());
        }
        if let Some(from) = response.headers.get("From") {
            ack.headers.set("From", from);
        }
        if let Some(to) = response.headers.get("To") {
            ack.headers.set("To", to);
        }
        ack.headers.set("Call-ID", call_id.clone());
        ack.headers
            .set("CSeq", CSeq::new(cseq.seq, Method::Ack).to_string());
        ack.headers.set("Max-Forwards", "70");
        if bye_already_sent_for_dialog {
            if let Some(call) = self.calls.get_mut(&call_id) {
                call.last_ack_for_2xx = Some(ack.clone());
            }
            let _ = self.transactions.send_ack_for_2xx(ack);
            return;
        }
        let _ = self.transactions.send_ack_for_2xx(ack);

        let bye_branch = self.next_branch();
        let mut bye = SipRequest::new(Method::Bye, target_uri);
        bye.headers.add(
            "Via",
            Via::new(
                self.config.transport.via_proto(),
                format!("{}:{}", self.config.local_host, self.config.local_sip_port),
                bye_branch,
            )
            .to_string(),
        );
        for route in &route_set {
            bye.headers
                .add("Route", NameAddr::new(route.clone()).to_string());
        }
        if let Some(from) = response.headers.get("From") {
            bye.headers.set("From", from);
        }
        if let Some(to) = response.headers.get("To") {
            bye.headers.set("To", to);
        }
        bye.headers.set("Call-ID", call_id);
        bye.headers
            .set("CSeq", CSeq::new(bye_cseq, Method::Bye).to_string());
        bye.headers.set("Max-Forwards", "70");
        let _ = self.transactions.start_client_transaction(bye, now);
    }

    fn rollback_reinvite(&mut self, call_id: &str) {
        let hold_revert = if let Some(call) = self.calls.get_mut(call_id) {
            call.active_invite_tx = None;
            call.active_invite_req = None;
            call.state = CallState::Established;
            if let Some(rb) = call.pending_reinvite_rollback.take() {
                let changed = call.local_hold != rb.prev_local_hold;
                call.local_sdp = rb.prev_local_sdp;
                call.sdp_version = rb.prev_sdp_version;
                call.local_hold = rb.prev_local_hold;
                call.local_rtp_port = rb.prev_local_rtp_port;
                changed.then_some((call.local_hold, call.remote_hold))
            } else {
                None
            }
        } else {
            None
        };
        if let Some((local_hold, remote_hold)) = hold_revert {
            self.pending_events.push_back(UaEvent::CallHoldChanged {
                call_id: call_id.to_string(),
                local_hold,
                remote_hold,
            });
        }
    }

    fn on_transaction_timeout(&mut self, tx_id: TransactionId, now: Instant) {
        if self.reg_session.active_tx.as_ref() == Some(&tx_id) {
            self.reg_session.active_tx = None;
            self.set_registration_state(RegistrationState::Failed {
                status_code: None,
                reason: "REGISTER transaction timed out".to_string(),
            });
            return;
        }
        if self.mwi_session.active_tx.as_ref() == Some(&tx_id) {
            self.mwi_session.active_tx = None;
            if self.mwi_session.pending_expires == 0 {
                let cid = self.next_call_id();
                let tag = self.next_tag();
                self.mwi_session.reset_dialog(cid, tag);
            } else if matches!(self.config.mwi_mode, MwiMode::Solicited | MwiMode::Auto)
                && !self.mwi_session.passive_unsolicited_latched
                && matches!(self.reg_state, RegistrationState::Registered { .. })
            {
                let cid = self.next_call_id();
                let tag = self.next_tag();
                self.mwi_session.reset_dialog(cid, tag);
                self.mwi_session.subscribe_due_at = Some(now + Duration::from_secs(10));
            }
            return;
        }

        if let Some((blf_key, sub_kind)) = self.tx_to_blf.remove(&tx_id) {
            let registered = matches!(self.reg_state, RegistrationState::Registered { .. });
            let cid = self.next_call_id();
            let ltag = self.next_tag();
            let mut remove_session = false;
            let mut is_unsub = false;
            if let Some(s) = self.blf_sessions.get_mut(&blf_key) {
                is_unsub = s.unsubscribing;
                if let Some(leg) = s.leg_mut(sub_kind) {
                    leg.reset_dialog(cid, ltag);
                    if !is_unsub && registered && !leg.halted_until_reregister {
                        let delay = blf_backoff_delay(leg.error_backoff_step);
                        leg.error_backoff_step = leg.error_backoff_step.saturating_add(1);
                        leg.subscribe_due_at = Some(now + delay);
                    }
                }
                if is_unsub {
                    remove_session = !s.has_active_leg_or_tx();
                } else {
                    match sub_kind {
                        BlfSubKind::Dialog => {
                            s.dialog_outcome = DialogLegOutcome::OfflineTransient;
                            s.dialogs.clear();
                        }
                        BlfSubKind::Presence => {
                            s.presence_outcome = PresenceLegOutcome::OfflineTransient;
                        }
                    }
                }
            }
            if remove_session {
                self.remove_blf_session(&blf_key);
            } else if !is_unsub {
                self.publish_blf_snapshot_if_changed(&blf_key);
            }
            return;
        }

        if let Some(task) = self.active_msg_txs.remove(&tx_id) {
            let target_key = task.target_key.clone();
            if self.udp_msg_in_flight.get(&target_key) == Some(&tx_id) {
                self.udp_msg_in_flight.remove(&target_key);
            }
            self.pending_events.push_back(UaEvent::MessageStatus {
                message_id: task.message_id,
                status: MessageDeliveryStatus::Failed,
                status_code: None,
                reason: "MESSAGE transaction timed out".to_string(),
            });
            self.pump_next_udp_message(&target_key, now);
            return;
        }

        if let Some((call_id, kind)) = self.tx_to_call.remove(&tx_id) {
            match kind {
                CallTxKind::Invite | CallTxKind::Bye => {
                    self.terminate_call(&call_id, None, "SIP transaction timed out".to_string());
                }
                CallTxKind::ReInvite => {
                    self.rollback_reinvite(&call_id);
                    self.pending_events.push_back(UaEvent::ProtocolWarning(
                        "re-INVITE transaction timed out".to_string(),
                    ));
                }
                CallTxKind::Update => {
                    if let Some(call) = self.calls.get_mut(&call_id) {
                        call.active_update_tx = None;
                        call.active_update_req = None;
                    }
                    self.pending_events.push_back(UaEvent::ProtocolWarning(
                        "UPDATE transaction timed out".to_string(),
                    ));
                }
                CallTxKind::Info => {
                    if let Some(call) = self.calls.get_mut(&call_id) {
                        call.active_info_payload = None;
                    }
                    self.pending_events.push_back(UaEvent::ProtocolWarning(
                        "INFO DTMF transaction timed out".to_string(),
                    ));
                }
                CallTxKind::Cancel | CallTxKind::Prack | CallTxKind::Refer | CallTxKind::Notify => {
                }
            }
        }
    }

    fn terminate_call(&mut self, call_id: &str, status_code: Option<u16>, reason: String) {
        self.terminate_call_with_reason(call_id, status_code, reason, None);
    }

    fn terminate_call_with_reason(
        &mut self,
        call_id: &str,
        status_code: Option<u16>,
        reason: String,
        reason_header: Option<ReasonHeader>,
    ) {
        if let Some(mut call) = self.calls.remove(call_id) {
            let answered_elsewhere = status_code != Some(486)
                && call.direction == CallDirection::Inbound
                && matches!(call.state, CallState::Incoming | CallState::Ringing)
                && reason_header
                    .as_ref()
                    .is_some_and(ReasonHeader::is_answered_elsewhere);
            call.state = CallState::Terminated;
            if let Some(tx) = call.active_invite_tx.take() {
                self.transactions.abort_client_transaction(&tx);
            }
            if let Some(tx) = call.active_update_tx.take() {
                self.transactions.abort_client_transaction(&tx);
            }
            if let Some(tx) = call.active_bye_tx.take() {
                self.transactions.abort_client_transaction(&tx);
            }
            self.tx_to_call.retain(|_, (cid, _)| cid != call_id);
            self.pending_events.push_back(UaEvent::CallTerminated {
                call_id: call_id.to_string(),
                status_code,
                reason,
                reason_header,
                answered_elsewhere,
            });
        }
    }

    fn apply_uas_session_timer_to_response(
        &mut self,
        call_id: &str,
        request: &SipRequest,
        resp: &mut SipResponse,
        now: Instant,
    ) {
        let req_se = request
            .headers
            .get("Session-Expires")
            .and_then(|v| SessionExpires::parse(v).ok());
        let supports_timer = has_header_token(&request.headers, "Supported", "timer")
            || has_header_token(&request.headers, "Require", "timer");

        let chosen_se = if let Some(se) = req_se.as_ref() {
            Some(se.delta_seconds.max(self.config.min_se_secs).max(2))
        } else if supports_timer {
            self.config
                .session_expires_secs
                .map(|se| se.max(self.config.min_se_secs).max(2))
        } else {
            None
        };

        let Some(se_secs) = chosen_se else {
            if let Some(call) = self.calls.get_mut(call_id) {
                call.session_expires_secs = None;
                call.session_refresh_at = None;
                call.session_expire_at = None;
            }
            return;
        };
        let requested_uas =
            req_se.as_ref().and_then(|s| s.refresher) == Some(SessionRefresher::Uas);
        // RFC 4028 §9 Table 2: UAS may select refresher=uac + Require: timer only when UAC supports timer.
        let role = if requested_uas || !supports_timer {
            SessionRefresher::Uas
        } else {
            SessionRefresher::Uac
        };
        resp.headers.set(
            "Session-Expires",
            SessionExpires::new(se_secs, Some(role)).to_string(),
        );
        if role == SessionRefresher::Uac {
            // RFC 4028 §9: when UAS assigns `refresher=uac`, response MUST include `Require: timer`.
            add_header_token(&mut resp.headers, "Require", "timer");
        }
        let is_local_refresher = role == SessionRefresher::Uas;
        if let Some(call) = self.calls.get_mut(call_id) {
            call.session_expires_secs = Some(se_secs);
            call.session_refresher_is_local = is_local_refresher;
            call.session_expire_at = Some(now + Duration::from_secs(u64::from(se_secs)));
            call.session_refresh_at = if is_local_refresher {
                Some(now + Duration::from_secs(u64::from(se_secs / 2).max(1)))
            } else {
                None
            };
        }
    }

    fn apply_uac_session_timer_from_response(
        &mut self,
        call_id: &str,
        response: &SipResponse,
        now: Instant,
    ) {
        let Some(raw) = response.headers.get("Session-Expires") else {
            if let Some(call) = self.calls.get_mut(call_id) {
                call.session_expires_secs = None;
                call.session_refresh_at = None;
                call.session_expire_at = None;
            }
            return;
        };
        let Ok(parsed) = SessionExpires::parse(raw) else {
            return;
        };
        let se_secs = parsed.delta_seconds.max(2);
        let is_local_refresher = parsed.refresher != Some(SessionRefresher::Uas);
        if let Some(call) = self.calls.get_mut(call_id) {
            call.session_expires_secs = Some(se_secs);
            call.session_refresher_is_local = is_local_refresher;
            call.session_expire_at = Some(now + Duration::from_secs(u64::from(se_secs)));
            call.session_refresh_at = if is_local_refresher {
                Some(now + Duration::from_secs(u64::from(se_secs / 2).max(1)))
            } else {
                None
            };
        }
    }

    fn compute_auth_header(
        &mut self,
        response: &SipResponse,
        method: &Method,
        digest_uri: &str,
    ) -> Result<(&'static str, String, bool), SipError> {
        let (header_name_in, auth_header_name, missing_hdr) = if response.status_code == 407 {
            (
                "Proxy-Authenticate",
                "Proxy-Authorization",
                "Proxy-Authenticate",
            )
        } else {
            ("WWW-Authenticate", "Authorization", "WWW-Authenticate")
        };

        let raw_challenges = response.headers.get_all(header_name_in);
        if raw_challenges.is_empty() {
            return Err(SipError::MissingHeader(missing_hdr));
        }

        let mut challenges = Vec::new();
        let mut last_err: Option<SipError> = None;
        for raw in raw_challenges {
            match DigestChallenge::parse(raw) {
                Ok(ch) => challenges.push(ch),
                Err(err) => last_err = Some(err),
            }
        }
        if challenges.is_empty() {
            return Err(last_err.unwrap_or(SipError::MissingHeader(missing_hdr)));
        }

        // Prefer stronger SHA-256 / SHA-256-sess challenges over MD5 / MD5-sess when offered together.
        challenges.sort_by_key(|ch| match ch.algorithm {
            DigestAlgorithm::Sha256 | DigestAlgorithm::Sha256Sess => 0u8,
            DigestAlgorithm::Md5 | DigestAlgorithm::Md5Sess => 1u8,
        });

        let cnonce = self.next_cnonce();
        let creds = DigestCredentials::new(
            self.config.username.clone(),
            self.config.password.clone(),
            Some(cnonce),
        );
        for challenge in challenges {
            match creds.authorize(&challenge, method, digest_uri) {
                Ok(value) => return Ok((auth_header_name, value, challenge.stale)),
                Err(err) => last_err = Some(err),
            }
        }
        Err(last_err.unwrap_or(SipError::MissingHeader(missing_hdr)))
    }
}

fn fallback_instance_tag(config: &UaConfig) -> u32 {
    let mut hash: u32 = 0x811c_9dc5;
    for b in config
        .local_host
        .as_bytes()
        .iter()
        .chain(b"|")
        .chain(config.username.as_bytes())
        .chain(&config.local_sip_port.to_le_bytes())
    {
        hash ^= u32::from(*b);
        hash = hash.wrapping_mul(0x0100_0193);
    }
    hash.max(1)
}

fn effective_instance_seed(config: &UaConfig) -> u64 {
    if config.instance_seed == 0 {
        u64::from(fallback_instance_tag(config))
    } else {
        config.instance_seed
    }
}

fn splitmix64(mut x: u64) -> u64 {
    x = x.wrapping_add(0x9e37_79b9_7f4a_7c15);
    x = (x ^ (x >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    x = (x ^ (x >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    x ^ (x >> 31)
}

fn has_header_token(headers: &crate::sip::Headers, name: &str, token: &str) -> bool {
    headers.get_all(name).iter().any(|hdr| {
        hdr.split(',')
            .any(|part| part.trim().eq_ignore_ascii_case(token))
    })
}

fn add_header_token(headers: &mut crate::sip::Headers, name: &str, token: &str) {
    if has_header_token(headers, name, token) {
        return;
    }
    let existing = headers.get_all(name);
    if existing.is_empty() {
        headers.set(name, token);
    } else {
        let mut merged = existing.join(", ");
        merged.push_str(", ");
        merged.push_str(token);
        headers.set(name, merged);
    }
}

fn parse_optional_sdp(body: &[u8]) -> Option<SdpSession> {
    if body.is_empty() {
        return None;
    }
    let text = std::str::from_utf8(body).ok()?;
    SdpSession::parse(text).ok()
}

fn contact_matches_local(contact: &SipUri, local: &SipUri) -> bool {
    contact.user == local.user
        && contact.host.eq_ignore_ascii_case(&local.host)
        && contact.port.unwrap_or(5060) == local.port.unwrap_or(5060)
}

fn extract_register_expires(resp: &SipResponse, local_contact: &SipUri) -> Option<u32> {
    if let Ok(contacts) = resp.contacts() {
        if let Some(matched) = contacts
            .iter()
            .find(|c| contact_matches_local(&c.uri, local_contact))
        {
            if let Some(exp) = matched.expires {
                return Some(exp);
            }
        }
        // Fallback for NAT-rewritten single-binding responses where the registrar replaced host/port.
        if contacts.len() == 1 {
            if let Some(exp) = contacts[0].expires {
                return Some(exp);
            }
        }
    }
    resp.headers
        .get("Expires")
        .and_then(|v| v.trim().parse::<u32>().ok())
}

fn extract_record_routes(headers: &crate::sip::Headers, reverse_for_uac: bool) -> Vec<SipUri> {
    let mut routes = Vec::new();
    for raw in headers.get_all("Record-Route") {
        if let Ok(addrs) = NameAddr::parse_list(raw) {
            for addr in addrs {
                routes.push(addr.uri);
            }
        }
    }
    if reverse_for_uac {
        routes.reverse();
    }
    routes
}

fn intersect_answer_codecs(offer: &SdpSession, answer: &SdpSession) -> Vec<RtpCodec> {
    let mut matched = Vec::new();
    for ans_codec in &answer.codecs {
        if let Some(off_codec) = offer.codecs.iter().find(|c| {
            c.encoding_name
                .eq_ignore_ascii_case(&ans_codec.encoding_name)
                && c.clock_rate == ans_codec.clock_rate
        }) {
            matched.push(RtpCodec {
                payload_type: ans_codec.payload_type,
                encoding_name: ans_codec.encoding_name.clone(),
                clock_rate: ans_codec.clock_rate,
                channels: ans_codec.channels.or(off_codec.channels),
                fmtp: ans_codec.fmtp.clone().or_else(|| off_codec.fmtp.clone()),
            });
        }
    }
    if matched.is_empty() {
        answer.codecs.clone()
    } else {
        matched
    }
}

enum InDialogCheck {
    Valid(String),
    OutOfOrder500,
    NotFound481,
}

fn is_remote_hold(dir: Direction) -> bool {
    matches!(dir, Direction::SendOnly | Direction::Inactive)
}

fn constrain_answer_direction(offer_dir: Direction, local_hold: bool) -> Direction {
    let base = offer_dir.answer_direction();
    if !local_hold {
        base
    } else {
        match base {
            Direction::SendRecv => Direction::SendOnly,
            Direction::RecvOnly => Direction::Inactive,
            Direction::SendOnly | Direction::Inactive => base,
        }
    }
}

fn extract_reason_header(headers: &crate::sip::Headers) -> Option<ReasonHeader> {
    let reasons = ReasonHeader::from_headers(headers);
    if let Some(found) = reasons.iter().find(|r| r.is_answered_elsewhere()) {
        return Some(found.clone());
    }
    reasons.into_iter().next()
}

fn parse_sipfrag_status(body: &[u8]) -> (u16, String) {
    let Ok(text) = std::str::from_utf8(body) else {
        return (0, String::new());
    };
    let Some(first_line) = text.lines().next().map(str::trim) else {
        return (0, String::new());
    };
    let rest = first_line
        .strip_prefix("SIP/2.0 ")
        .unwrap_or(first_line)
        .trim();
    let mut parts = rest.splitn(2, char::is_whitespace);
    let code = parts
        .next()
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or(0);
    let reason = parts.next().map(str::trim).unwrap_or("").to_string();
    (code, reason)
}

fn normalize_dtmf_char(ch: char) -> Option<char> {
    let up = ch.to_ascii_uppercase();
    match up {
        '0'..='9' | '*' | '#' | 'A'..='D' => Some(up),
        _ => None,
    }
}

fn parse_dtmf_signal_token(raw: &str) -> Option<char> {
    let token = raw.trim().trim_matches('"');
    if token == "10" {
        return Some('*');
    }
    if token == "11" {
        return Some('#');
    }
    let mut chars = token.chars();
    let first = chars.next()?;
    if chars.next().is_some() {
        return None;
    }
    normalize_dtmf_char(first)
}

fn parse_sip_info_dtmf(body: &[u8], media_type: &str) -> Option<(char, u32)> {
    let text = std::str::from_utf8(body).ok()?.trim();
    if text.is_empty() {
        return None;
    }

    if media_type == "application/dtmf" {
        if let Some(digit) = parse_dtmf_signal_token(text) {
            return Some((digit, 160));
        }
    }

    let mut signal: Option<char> = None;
    let mut duration_ms: u32 = 160;
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let (key, val) = trimmed
            .split_once('=')
            .or_else(|| trimmed.split_once(':'))?;
        let key_lc = key.trim().to_ascii_lowercase();
        if key_lc == "signal" {
            signal = parse_dtmf_signal_token(val);
        } else if key_lc == "duration" {
            duration_ms = val.trim().parse::<u32>().ok()?.clamp(40, 5_000);
        }
    }
    signal.map(|d| (d, duration_ms))
}

fn sanitize_user_agent(raw: &str) -> String {
    let cleaned: String = raw.chars().filter(|&c| c != '\r' && c != '\n').collect();
    let trimmed = cleaned.trim();
    if trimmed.is_empty() {
        DEFAULT_USER_AGENT.to_string()
    } else {
        trimmed.to_string()
    }
}

fn parse_subscription_state(raw: &str) -> (String, Option<u32>, Option<String>) {
    let mut parts = raw.split(';');
    let state = parts
        .next()
        .map(|s| s.trim().to_ascii_lowercase())
        .unwrap_or_default();
    let mut expires = None;
    let mut reason = None;
    for param in parts {
        if let Some((k, v)) = param.split_once('=') {
            let key = k.trim().to_ascii_lowercase();
            let val = v.trim().trim_matches('"');
            if key == "expires" {
                expires = val.parse::<u32>().ok();
            } else if key == "reason" && !val.is_empty() {
                reason = Some(val.to_ascii_lowercase());
            }
        }
    }
    (state, expires, reason)
}

fn normalize_blf_key(uri: &SipUri) -> String {
    let scheme = match uri.scheme {
        SipScheme::Sip => "sip",
        SipScheme::Sips => "sips",
        SipScheme::Tel => "tel",
    };
    let user = uri.user.as_deref().unwrap_or("");
    let host = uri.host.to_ascii_lowercase();
    match (user.is_empty(), uri.port) {
        (false, Some(port)) => format!("{scheme}:{user}@{host}:{port}"),
        (false, None) => format!("{scheme}:{user}@{host}"),
        (true, Some(port)) => format!("{scheme}:{host}:{port}"),
        (true, None) => format!("{scheme}:{host}"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn user_agent_defaults_and_custom_sanitization_apply_to_register_and_invite() {
        let now = Instant::now();
        let registrar = SipUri::parse("sip:10.0.0.1:5060").unwrap();

        // Default UaConfig emits bmsip/<version>.
        let default_cfg = UaConfig::new(
            "1001",
            "secret",
            "pbx.local",
            registrar.clone(),
            "10.0.0.2",
            5060,
        );
        assert_eq!(default_cfg.effective_user_agent(), DEFAULT_USER_AGENT);
        let mut ua_def = UserAgent::new(default_cfg);
        ua_def.register(now).unwrap();
        let reg_bytes = ua_def.poll_transmit();
        let SipMessage::Request(reg_req) = SipMessage::parse(&reg_bytes[0]).unwrap() else {
            panic!("expected REGISTER request");
        };
        assert_eq!(reg_req.headers.get("User-Agent"), Some(DEFAULT_USER_AGENT));

        // Custom User-Agent applies to REGISTER and INVITE, stripping CRLF injection and empty strings fall back.
        let custom_ua = format!("bmphone/0.6.6 ({DEFAULT_USER_AGENT})");
        let cfg = UaConfig::new(
            "1001",
            "secret",
            "pbx.local",
            registrar.clone(),
            "10.0.0.2",
            5060,
        )
        .with_user_agent(format!("  {custom_ua}\r\n"));
        assert_eq!(cfg.effective_user_agent(), custom_ua);
        let empty_fallback =
            UaConfig::new("1001", "secret", "pbx.local", registrar, "10.0.0.2", 5060)
                .with_user_agent("  \r\n ");
        assert_eq!(empty_fallback.effective_user_agent(), DEFAULT_USER_AGENT);

        let mut ua = UserAgent::new(cfg);
        ua.register(now).unwrap();
        let bytes = ua.poll_transmit();
        let SipMessage::Request(custom_reg) = SipMessage::parse(&bytes[0]).unwrap() else {
            panic!("expected custom REGISTER request");
        };
        assert_eq!(
            custom_reg.headers.get("User-Agent"),
            Some(custom_ua.as_str())
        );

        let target = SipUri::parse("sip:1002@pbx.local").unwrap();
        ua.dial(target, 20000, now).unwrap();
        let inv_bytes = ua.poll_transmit();
        let SipMessage::Request(inv_req) = SipMessage::parse(&inv_bytes[0]).unwrap() else {
            panic!("expected INVITE request");
        };
        assert_eq!(inv_req.headers.get("User-Agent"), Some(custom_ua.as_str()));
    }

    #[test]
    fn mwi_auto_accepts_unsolicited_notify_and_cancels_subscribe() {
        let now = Instant::now();
        let registrar = SipUri::parse("sip:10.0.0.1:5060").unwrap();
        let cfg = UaConfig::new(
            "1001",
            "secret1001",
            "pbx.local",
            registrar,
            "10.0.0.2",
            5060,
        )
        .with_mwi_mode(MwiMode::Auto);
        let mut ua = UserAgent::new(cfg);

        ua.register(now).unwrap();
        let reg_bytes = ua.poll_transmit();
        let SipMessage::Request(reg_req) = SipMessage::parse(&reg_bytes[0]).unwrap() else {
            panic!("expected REGISTER");
        };
        assert_eq!(reg_req.headers.get("Allow-Events"), Some(ALLOW_EVENTS));
        let mut reg_ok = reg_req.create_response(200, "OK").unwrap();
        reg_ok.headers.set("Expires", "300");
        reg_ok
            .headers
            .set("To", "<sip:1001@pbx.local>;tag=srv-reg-1");
        let events = ua.receive_message(SipMessage::Response(reg_ok), now);
        assert!(events.iter().any(|e| matches!(
            e,
            UaEvent::RegistrationChanged(RegistrationState::Registered { .. })
        )));
        assert!(ua.poll_transmit().is_empty());

        // PBX sends unsolicited out-of-dialog NOTIFY immediately after REGISTER.
        let mut notify = SipRequest::new(
            Method::Notify,
            SipUri::parse("sip:1001@10.0.0.2:5060;transport=udp").unwrap(),
        )
        .with_body(
            MWI_CONTENT_TYPE,
            b"Messages-Waiting: yes\r\nMessage-Account: sip:*97@10.0.0.1\r\nVoice-Message: 2/1 (1/0)\r\n"
                .to_vec(),
        );
        notify.headers.add(
            "Via",
            Via::new("UDP", "10.0.0.1:5060", "z9hG4bK-mwi-unsol-1").to_string(),
        );
        notify
            .headers
            .set("From", "<sip:1001@10.0.0.1>;tag=ast-mwi-1");
        notify.headers.set("To", "<sip:1001@10.0.0.2>");
        notify.headers.set("Call-ID", "ast-unsol-mwi-1@10.0.0.1");
        notify
            .headers
            .set("CSeq", CSeq::new(1, Method::Notify).to_string());
        notify.headers.set("Event", "message-summary");
        notify.headers.set("Subscription-State", "active");

        let events = ua.receive_message(SipMessage::Request(notify), now);
        let tx_pkts = ua.poll_transmit();
        assert_eq!(tx_pkts.len(), 1);
        let SipMessage::Response(notify_resp) = SipMessage::parse(&tx_pkts[0]).unwrap() else {
            panic!("expected 200 OK response to unsolicited NOTIFY");
        };
        assert_eq!(notify_resp.status_code, 200);
        assert!(events.iter().any(|e| matches!(
            e,
            UaEvent::MessageSummaryUpdated(s)
                if s.messages_waiting
                    && s.new_voice_count() == 2
                    && s.old_voice_count() == 1
                    && s.urgent_new_voice_count() == 1
        )));

        // Advancing past the 1.5 s Auto SUBSCRIBE delay must NOT transmit SUBSCRIBE because unsolicited MWI latched.
        let _ = ua.handle_timeout(now + Duration::from_secs(2));
        assert!(ua.poll_transmit().is_empty());
    }

    #[test]
    fn mwi_solicited_subscribe_handles_digest_auth_notify_and_unsubscribe() {
        let now = Instant::now();
        let registrar = SipUri::parse("sip:10.0.0.1:5060").unwrap();
        let cfg = UaConfig::new(
            "1002",
            "secret1002",
            "pbx.local",
            registrar,
            "10.0.0.2",
            5060,
        )
        .with_mwi_mode(MwiMode::Solicited)
        .with_mwi_expires_secs(600);
        let mut ua = UserAgent::new(cfg);

        ua.register(now).unwrap();
        let reg_bytes = ua.poll_transmit();
        let SipMessage::Request(reg_req) = SipMessage::parse(&reg_bytes[0]).unwrap() else {
            panic!("expected REGISTER");
        };
        let mut reg_ok = reg_req.create_response(200, "OK").unwrap();
        reg_ok.headers.set("Expires", "300");
        reg_ok
            .headers
            .set("To", "<sip:1002@pbx.local>;tag=srv-reg-2");
        ua.receive_message(SipMessage::Response(reg_ok), now);

        // Solicited mode emits initial SUBSCRIBE immediately on 200 OK REGISTER.
        let sub_bytes = ua.poll_transmit();
        assert_eq!(sub_bytes.len(), 1);
        let SipMessage::Request(sub_req) = SipMessage::parse(&sub_bytes[0]).unwrap() else {
            panic!("expected SUBSCRIBE");
        };
        assert_eq!(sub_req.method, Method::Subscribe);
        assert_eq!(sub_req.headers.get("Event"), Some("message-summary"));
        assert_eq!(sub_req.headers.get("Expires"), Some("600"));

        // 401 Digest challenge triggers authenticated SUBSCRIBE retry.
        let mut unauth = sub_req.create_response(401, "Unauthorized").unwrap();
        unauth.headers.set(
            "WWW-Authenticate",
            "Digest realm=\"pbx.local\", nonce=\"mwi-nonce-1\", algorithm=MD5, qop=\"auth\"",
        );
        unauth.headers.set("To", "<sip:1002@pbx.local>;tag=srv-401");
        ua.receive_message(SipMessage::Response(unauth), now);

        let auth_sub_bytes = ua.poll_transmit();
        assert_eq!(auth_sub_bytes.len(), 1);
        let SipMessage::Request(auth_sub) = SipMessage::parse(&auth_sub_bytes[0]).unwrap() else {
            panic!("expected authenticated SUBSCRIBE");
        };
        assert_eq!(auth_sub.method, Method::Subscribe);
        assert!(auth_sub.headers.get("Authorization").is_some());

        // 202 Accepted establishes the MWI dialog.
        let mut acc = auth_sub.create_response(202, "Accepted").unwrap();
        acc.headers.set("To", "<sip:1002@pbx.local>;tag=srv-sub-1");
        acc.headers.set("Expires", "600");
        acc.headers.set("Contact", "<sip:1002@10.0.0.1:5060>");
        ua.receive_message(SipMessage::Response(acc), now);

        // In-dialog NOTIFY updates state and replies 200 OK with matching To tag.
        let mut in_notify = SipRequest::new(
            Method::Notify,
            SipUri::parse("sip:1002@10.0.0.2:5060;transport=udp").unwrap(),
        )
        .with_body(
            MWI_CONTENT_TYPE,
            b"Messages-Waiting: yes\r\nMessage-Account: sip:*97@pbx.local\r\nVoice-Message: 1/0\r\n"
                .to_vec(),
        );
        in_notify.headers.add(
            "Via",
            Via::new("UDP", "10.0.0.1:5060", "z9hG4bK-mwi-in-1").to_string(),
        );
        in_notify
            .headers
            .set("From", "<sip:1002@pbx.local>;tag=srv-sub-1");
        in_notify
            .headers
            .set("To", auth_sub.headers.get("From").unwrap());
        in_notify
            .headers
            .set("Call-ID", auth_sub.call_id().unwrap());
        in_notify
            .headers
            .set("CSeq", CSeq::new(1, Method::Notify).to_string());
        in_notify.headers.set("Event", "message-summary");
        in_notify
            .headers
            .set("Subscription-State", "active;expires=600");

        let events = ua.receive_message(SipMessage::Request(in_notify), now);
        assert!(events.iter().any(|e| matches!(
            e,
            UaEvent::MessageSummaryUpdated(s) if s.messages_waiting && s.new_voice_count() == 1
        )));
        let notify_ok_bytes = ua.poll_transmit();
        let SipMessage::Response(notify_ok) = SipMessage::parse(&notify_ok_bytes[0]).unwrap()
        else {
            panic!("expected 200 OK to in-dialog NOTIFY");
        };
        assert_eq!(notify_ok.status_code, 200);

        // Unregistering sends Expires: 0 SUBSCRIBE alongside REGISTER Expires: 0.
        ua.unregister(now + Duration::from_secs(1)).unwrap();
        let unreg_pkts = ua.poll_transmit();
        assert_eq!(unreg_pkts.len(), 2);
        let SipMessage::Request(unsub_req) = SipMessage::parse(&unreg_pkts[0]).unwrap() else {
            panic!("expected SUBSCRIBE Expires: 0");
        };
        assert_eq!(unsub_req.method, Method::Subscribe);
        assert_eq!(unsub_req.headers.get("Expires"), Some("0"));
        assert!(unsub_req.to().unwrap().tag.as_deref() == Some("srv-sub-1"));
    }

    #[test]
    fn mwi_auto_falls_back_on_489_and_disabled_rejects_mwi() {
        let now = Instant::now();
        let registrar = SipUri::parse("sip:10.0.0.1:5060").unwrap();
        let cfg = UaConfig::new(
            "1003",
            "secret1003",
            "pbx.local",
            registrar.clone(),
            "10.0.0.2",
            5060,
        )
        .with_mwi_mode(MwiMode::Auto);
        let mut ua = UserAgent::new(cfg);

        ua.register(now).unwrap();
        let reg_bytes = ua.poll_transmit();
        let SipMessage::Request(reg_req) = SipMessage::parse(&reg_bytes[0]).unwrap() else {
            panic!("expected REGISTER");
        };
        let mut reg_ok = reg_req.create_response(200, "OK").unwrap();
        reg_ok.headers.set("Expires", "300");
        reg_ok.headers.set("To", "<sip:1003@pbx.local>;tag=srv-3");
        ua.receive_message(SipMessage::Response(reg_ok), now);

        // Wait 1.6s so Auto sends SUBSCRIBE.
        let _ = ua.handle_timeout(now + Duration::from_millis(1600));
        let sub_bytes = ua.poll_transmit();
        assert_eq!(sub_bytes.len(), 1);
        let SipMessage::Request(sub_req) = SipMessage::parse(&sub_bytes[0]).unwrap() else {
            panic!("expected Auto SUBSCRIBE");
        };
        assert_eq!(sub_req.method, Method::Subscribe);

        // Server rejects SUBSCRIBE with 489 Bad Event -> Auto silently latches passive mode without warning.
        let mut bad_ev = sub_req.create_response(489, "Bad Event").unwrap();
        bad_ev.headers.set("To", "<sip:1003@pbx.local>;tag=srv-489");
        let evs = ua.receive_message(SipMessage::Response(bad_ev), now);
        assert!(
            !evs.iter().any(|e| matches!(e, UaEvent::ProtocolWarning(_))),
            "489 Bad Event in Auto mode must not emit ProtocolWarning"
        );
        // Subsequent unsolicited NOTIFY still succeeds.
        let mut notify = SipRequest::new(
            Method::Notify,
            SipUri::parse("sip:1003@10.0.0.2:5060;transport=udp").unwrap(),
        )
        .with_body(
            MWI_CONTENT_TYPE,
            b"Messages-Waiting: no\r\nVoice-Message: 0/0\r\n".to_vec(),
        );
        notify.headers.add(
            "Via",
            Via::new("UDP", "10.0.0.1:5060", "z9hG4bK-mwi-3").to_string(),
        );
        notify.headers.set("From", "<sip:1003@10.0.0.1>;tag=ast-3");
        notify.headers.set("To", "<sip:1003@10.0.0.2>");
        notify.headers.set("Call-ID", "ast-unsol-3@10.0.0.1");
        notify
            .headers
            .set("CSeq", CSeq::new(1, Method::Notify).to_string());
        notify.headers.set("Event", "message-summary");
        let evs = ua.receive_message(SipMessage::Request(notify), now);
        assert!(evs
            .iter()
            .any(|e| matches!(e, UaEvent::MessageSummaryUpdated(s) if !s.messages_waiting)));

        // MwiMode::Disabled rejects Event: message-summary with 489 Bad Event.
        let disabled_cfg = UaConfig::new("1004", "pw", "pbx.local", registrar, "10.0.0.2", 5060);
        let mut disabled_ua = UserAgent::new(disabled_cfg);
        let mut disabled_notify = SipRequest::new(
            Method::Notify,
            SipUri::parse("sip:1004@10.0.0.2:5060;transport=udp").unwrap(),
        )
        .with_body(MWI_CONTENT_TYPE, b"Messages-Waiting: yes\r\n".to_vec());
        disabled_notify.headers.add(
            "Via",
            Via::new("UDP", "10.0.0.1:5060", "z9hG4bK-mwi-4").to_string(),
        );
        disabled_notify
            .headers
            .set("From", "<sip:1004@10.0.0.1>;tag=ast-4");
        disabled_notify.headers.set("To", "<sip:1004@10.0.0.2>");
        disabled_notify
            .headers
            .set("Call-ID", "ast-unsol-4@10.0.0.1");
        disabled_notify
            .headers
            .set("CSeq", CSeq::new(1, Method::Notify).to_string());
        disabled_notify.headers.set("Event", "message-summary");
        disabled_ua.receive_message(SipMessage::Request(disabled_notify), now);
        let tx = disabled_ua.poll_transmit();
        let SipMessage::Response(r489) = SipMessage::parse(&tx[0]).unwrap() else {
            panic!("expected 489 response when MwiMode::Disabled");
        };
        assert_eq!(r489.status_code, 489);
    }

    #[test]
    fn blf_dialog_subscription_handles_digest_early_notify_full_partial_and_unsubscribe() {
        let now = Instant::now();
        let registrar = SipUri::parse("sip:10.0.0.1:5060").unwrap();
        let cfg = UaConfig::new(
            "1001",
            "secret1001",
            "pbx.local",
            registrar,
            "10.0.0.2",
            5060,
        )
        .with_blf_presence(false);
        let mut ua = UserAgent::new(cfg);

        let watched = SipUri::parse("sip:1002@pbx.local").unwrap();
        ua.set_blf_targets(vec![watched.clone()], now).unwrap();
        assert!(ua.poll_transmit().is_empty());

        // Complete registration; BLF SUBSCRIBE starts immediately on 200 OK.
        ua.register(now).unwrap();
        let reg_bytes = ua.poll_transmit();
        let SipMessage::Request(reg_req) = SipMessage::parse(&reg_bytes[0]).unwrap() else {
            panic!("expected REGISTER");
        };
        let mut reg_ok = reg_req.create_response(200, "OK").unwrap();
        reg_ok.headers.set("Expires", "300");
        reg_ok
            .headers
            .set("To", "<sip:1001@pbx.local>;tag=srv-reg-blf");
        ua.receive_message(SipMessage::Response(reg_ok), now);

        let sub_bytes = ua.poll_transmit();
        assert_eq!(sub_bytes.len(), 1);
        let SipMessage::Request(sub_req) = SipMessage::parse(&sub_bytes[0]).unwrap() else {
            panic!("expected BLF SUBSCRIBE");
        };
        assert_eq!(sub_req.method, Method::Subscribe);
        assert_eq!(sub_req.headers.get("Event"), Some("dialog"));
        assert_eq!(
            sub_req.headers.get("Accept"),
            Some("application/dialog-info+xml")
        );

        // 401 Digest challenge triggers authenticated SUBSCRIBE retry.
        let mut unauth = sub_req.create_response(401, "Unauthorized").unwrap();
        unauth.headers.set(
            "WWW-Authenticate",
            "Digest realm=\"pbx.local\", nonce=\"blf-nonce-1\", algorithm=MD5, qop=\"auth\"",
        );
        unauth.headers.set("To", "<sip:1002@pbx.local>;tag=srv-401");
        ua.receive_message(SipMessage::Response(unauth), now);

        let auth_sub_bytes = ua.poll_transmit();
        assert_eq!(auth_sub_bytes.len(), 1);
        let SipMessage::Request(auth_sub) = SipMessage::parse(&auth_sub_bytes[0]).unwrap() else {
            panic!("expected authenticated SUBSCRIBE");
        };
        assert!(auth_sub.headers.get("Authorization").is_some());

        // RFC 6665: NOTIFY arrives before 200 OK to SUBSCRIBE (forked / fast server) with `early` + Replaces data.
        let early_xml = br#"<dialog-info xmlns="urn:ietf:params:xml:ns:dialog-info" version="1" state="full" entity="sip:1002@pbx.local">
  <dialog id="d-1" call-id="cid-ring-1" local-tag="tag-1002" remote-tag="tag-1003" direction="recipient">
    <state>early</state>
    <remote><identity display="Charlie">sip:1003@pbx.local</identity></remote>
  </dialog>
</dialog-info>"#;
        let mut early_notify = SipRequest::new(
            Method::Notify,
            SipUri::parse("sip:1001@10.0.0.2:5060;transport=udp").unwrap(),
        )
        .with_body(BLF_CONTENT_TYPE, early_xml.to_vec());
        early_notify.headers.add(
            "Via",
            Via::new("UDP", "10.0.0.1:5060", "z9hG4bK-blf-1").to_string(),
        );
        early_notify
            .headers
            .set("From", "<sip:1002@pbx.local>;tag=blf-srv-tag");
        early_notify
            .headers
            .set("To", auth_sub.headers.get("From").unwrap());
        early_notify
            .headers
            .set("Call-ID", auth_sub.call_id().unwrap());
        early_notify
            .headers
            .set("CSeq", CSeq::new(1, Method::Notify).to_string());
        early_notify.headers.set("Event", "dialog");
        early_notify
            .headers
            .set("Subscription-State", "active;expires=600");

        let evs = ua.receive_message(SipMessage::Request(early_notify), now);
        assert!(evs.iter().any(|e| matches!(
            e,
            UaEvent::BlfUpdated {
                target,
                status: BlfStatus::Ringing,
                remote_uri: Some(ruri),
                remote_display: Some(rdisp),
                pickup_replaces: Some(rep),
                note: None,
            } if target == &watched
                && ruri == "sip:1003@pbx.local"
                && rdisp == "Charlie"
                && rep.call_id == "cid-ring-1"
                && rep.to_tag == "tag-1003"
                && rep.from_tag == "tag-1002"
                && rep.early_only
        )));
        let n1_ok = ua.poll_transmit();
        let SipMessage::Response(r200) = SipMessage::parse(&n1_ok[0]).unwrap() else {
            panic!("expected 200 OK to early NOTIFY");
        };
        assert_eq!(r200.status_code, 200);

        // Delayed 200 OK to SUBSCRIBE completes normally and schedules 80% refresh.
        let mut sub_ok = auth_sub.create_response(200, "OK").unwrap();
        sub_ok
            .headers
            .set("To", "<sip:1002@pbx.local>;tag=blf-srv-tag");
        sub_ok.headers.set("Expires", "600");
        sub_ok.headers.set("Contact", "<sip:1002@10.0.0.1:5060>");
        ua.receive_message(SipMessage::Response(sub_ok), now);

        // Partial NOTIFY transitions dialog from early -> confirmed -> Busy without Replaces.
        let busy_xml = br#"<dialog-info xmlns="urn:ietf:params:xml:ns:dialog-info" version="2" state="partial" entity="sip:1002@pbx.local">
  <dialog id="d-1" call-id="cid-ring-1" local-tag="tag-1002" remote-tag="tag-1003" direction="recipient">
    <state>confirmed</state>
  </dialog>
</dialog-info>"#;
        let mut busy_notify = SipRequest::new(
            Method::Notify,
            SipUri::parse("sip:1001@10.0.0.2:5060;transport=udp").unwrap(),
        )
        .with_body(BLF_CONTENT_TYPE, busy_xml.to_vec());
        busy_notify.headers.add(
            "Via",
            Via::new("UDP", "10.0.0.1:5060", "z9hG4bK-blf-2").to_string(),
        );
        busy_notify
            .headers
            .set("From", "<sip:1002@pbx.local>;tag=blf-srv-tag");
        busy_notify
            .headers
            .set("To", auth_sub.headers.get("From").unwrap());
        busy_notify
            .headers
            .set("Call-ID", auth_sub.call_id().unwrap());
        busy_notify
            .headers
            .set("CSeq", CSeq::new(2, Method::Notify).to_string());
        busy_notify.headers.set("Event", "dialog");
        busy_notify
            .headers
            .set("Subscription-State", "active;expires=600");
        let evs = ua.receive_message(SipMessage::Request(busy_notify), now);
        assert!(evs.iter().any(|e| matches!(
            e,
            UaEvent::BlfUpdated {
                status: BlfStatus::Busy,
                pickup_replaces: None,
                note: None,
                ..
            }
        )));
        let _ = ua.poll_transmit();

        // Removing watched target emits SUBSCRIBE (Expires: 0) with stored To-tag.
        ua.set_blf_targets(Vec::new(), now + Duration::from_secs(2))
            .unwrap();
        let unsub_pkts = ua.poll_transmit();
        assert_eq!(unsub_pkts.len(), 1);
        let SipMessage::Request(unsub_req) = SipMessage::parse(&unsub_pkts[0]).unwrap() else {
            panic!("expected SUBSCRIBE Expires: 0");
        };
        assert_eq!(unsub_req.method, Method::Subscribe);
        assert_eq!(unsub_req.headers.get("Event"), Some("dialog"));
        assert_eq!(unsub_req.headers.get("Expires"), Some("0"));
        assert_eq!(unsub_req.to().unwrap().tag.as_deref(), Some("blf-srv-tag"));
    }

    #[test]
    fn hybrid_blf_presence_tracks_registration_dnd_fallback_and_pbx_acl() {
        let now = Instant::now();
        let registrar = SipUri::parse("sip:pbx.local:5060").unwrap();
        let cfg = UaConfig::new(
            "1001",
            "secret1001",
            "pbx.local",
            registrar,
            "10.0.0.2",
            5060,
        );
        assert!(cfg.blf_presence_enabled);
        let mut ua = UserAgent::new(cfg);

        let watched = SipUri::parse("sip:1002@pbx.local").unwrap();
        ua.set_blf_targets(vec![watched.clone()], now).unwrap();
        ua.register(now).unwrap();
        let SipMessage::Request(reg_req) = SipMessage::parse(&ua.poll_transmit()[0]).unwrap()
        else {
            panic!("expected REGISTER");
        };
        let mut reg_ok = reg_req.create_response(200, "OK").unwrap();
        reg_ok.headers.set("Expires", "300");
        reg_ok
            .headers
            .set("To", "<sip:1001@pbx.local>;tag=srv-reg-hyb");
        ua.receive_message(SipMessage::Response(reg_ok), now);

        // Both Event: presence and Event: dialog SUBSCRIBEs are sent, presence first.
        let sub_pkts = ua.poll_transmit();
        assert_eq!(sub_pkts.len(), 2);
        let SipMessage::Request(pres_sub) = SipMessage::parse(&sub_pkts[0]).unwrap() else {
            panic!("expected presence SUBSCRIBE");
        };
        let SipMessage::Request(dlg_sub) = SipMessage::parse(&sub_pkts[1]).unwrap() else {
            panic!("expected dialog SUBSCRIBE");
        };
        assert_eq!(pres_sub.headers.get("Event"), Some("presence"));
        assert_eq!(pres_sub.headers.get("Accept"), Some(PRESENCE_ACCEPT_HEADER));
        assert_eq!(dlg_sub.headers.get("Event"), Some("dialog"));

        for (sub, tag) in [(&pres_sub, "p-tag-1"), (&dlg_sub, "d-tag-1")] {
            let mut ok = sub.create_response(200, "OK").unwrap();
            ok.headers.set("Expires", "600");
            ok.headers
                .set("To", format!("<sip:1002@pbx.local>;tag={tag}"));
            ua.receive_message(SipMessage::Response(ok), now);
        }

        let make_notify =
            |sub: &SipRequest, srv_tag: &str, cseq: u32, event: &str, ct: &str, body: &[u8]| {
                let mut n = SipRequest::new(
                    Method::Notify,
                    SipUri::parse("sip:1001@10.0.0.2:5060;transport=udp").unwrap(),
                )
                .with_body(ct, body.to_vec());
                n.headers.add(
                    "Via",
                    Via::new(
                        "UDP",
                        "10.0.0.1:5060",
                        format!("z9hG4bK-hyb-{srv_tag}-{event}-{cseq}"),
                    )
                    .to_string(),
                );
                n.headers
                    .set("From", format!("<sip:1002@pbx.local>;tag={srv_tag}"));
                n.headers.set("To", sub.headers.get("From").unwrap());
                n.headers.set("Call-ID", sub.call_id().unwrap());
                n.headers
                    .set("CSeq", CSeq::new(cseq, Method::Notify).to_string());
                n.headers.set("Event", event);
                n.headers.set("Subscription-State", "active;expires=600");
                n
            };

        // Empty dialog-info + PIDF closed -> Offline (unregistered peer).
        let empty_dlg = br#"<dialog-info version="1" state="full" entity="sip:1002@pbx.local"/>"#;
        let _ = ua.receive_message(
            SipMessage::Request(make_notify(
                &dlg_sub,
                "d-tag-1",
                1,
                "dialog",
                BLF_CONTENT_TYPE,
                empty_dlg,
            )),
            now,
        );
        let _ = ua.poll_transmit();
        let pidf_closed = br#"<presence entity="sip:1002@pbx.local"><tuple id="1"><status><basic>closed</basic></status></tuple></presence>"#;
        let evs = ua.receive_message(
            SipMessage::Request(make_notify(
                &pres_sub,
                "p-tag-1",
                1,
                "presence",
                PIDF_CONTENT_TYPE,
                pidf_closed,
            )),
            now,
        );
        let _ = ua.poll_transmit();
        assert!(evs.iter().any(|e| matches!(
            e,
            UaEvent::BlfUpdated {
                status: BlfStatus::Offline,
                note: Some(note),
                ..
            } if note == "Extension unregistered"
        )));

        // Dialog `early` overrides PIDF `closed` so pickup still works.
        let early_dlg = br#"<dialog-info version="2" state="full" entity="sip:1002@pbx.local"><dialog id="d1" call-id="c1" local-tag="l1" remote-tag="r1" direction="recipient"><state>early</state></dialog></dialog-info>"#;
        let evs = ua.receive_message(
            SipMessage::Request(make_notify(
                &dlg_sub,
                "d-tag-1",
                2,
                "dialog",
                BLF_CONTENT_TYPE,
                early_dlg,
            )),
            now,
        );
        let _ = ua.poll_transmit();
        assert!(evs.iter().any(|e| matches!(
            e,
            UaEvent::BlfUpdated {
                status: BlfStatus::Ringing,
                pickup_replaces: Some(_),
                ..
            }
        )));

        // Dialog returns to empty + PIDF open -> Idle; PIDF DND -> Busy with note.
        let term_dlg = br#"<dialog-info version="3" state="full" entity="sip:1002@pbx.local"/>"#;
        let _ = ua.receive_message(
            SipMessage::Request(make_notify(
                &dlg_sub,
                "d-tag-1",
                3,
                "dialog",
                BLF_CONTENT_TYPE,
                term_dlg,
            )),
            now,
        );
        let _ = ua.poll_transmit();
        let pidf_open = br#"<presence entity="sip:1002@pbx.local"><tuple id="1"><status><basic>open</basic></status></tuple></presence>"#;
        let evs = ua.receive_message(
            SipMessage::Request(make_notify(
                &pres_sub,
                "p-tag-1",
                2,
                "presence",
                PIDF_CONTENT_TYPE,
                pidf_open,
            )),
            now,
        );
        let _ = ua.poll_transmit();
        assert!(evs.iter().any(|e| matches!(
            e,
            UaEvent::BlfUpdated {
                status: BlfStatus::Idle,
                ..
            }
        )));

        let pidf_dnd = br#"<presence entity="sip:1002@pbx.local"><tuple id="1"><status><basic>open</basic></status></tuple><dm:person><rpid:activities><rpid:do-not-disturb/></rpid:activities><dm:note>DND</dm:note></dm:person></presence>"#;
        let evs = ua.receive_message(
            SipMessage::Request(make_notify(
                &pres_sub,
                "p-tag-1",
                3,
                "presence",
                PIDF_CONTENT_TYPE,
                pidf_dnd,
            )),
            now,
        );
        let _ = ua.poll_transmit();
        assert!(evs.iter().any(|e| matches!(
            e,
            UaEvent::BlfUpdated {
                status: BlfStatus::Busy,
                note: Some(note),
                ..
            } if note == "DND"
        )));

        // 489 Bad Event on presence halts presence leg without dropping dialog Idle.
        let t_489 = SipUri::parse("sip:1003@pbx.local").unwrap();
        let t_403 = SipUri::parse("sip:1004@pbx.local").unwrap();
        let t_404 = SipUri::parse("sip:9999@pbx.local").unwrap();
        ua.set_blf_targets(
            vec![watched, t_489.clone(), t_403.clone(), t_404.clone()],
            now,
        )
        .unwrap();
        let batch = ua.poll_transmit();
        assert_eq!(batch.len(), 6);
        let mut parsed_subs = Vec::new();
        for pkt in batch {
            let SipMessage::Request(r) = SipMessage::parse(&pkt).unwrap() else {
                panic!("expected SUBSCRIBE");
            };
            parsed_subs.push(r);
        }
        let find_sub = |user: &str, ev: &str| {
            parsed_subs
                .iter()
                .find(|r| r.uri.user.as_deref() == Some(user) && r.headers.get("Event") == Some(ev))
                .unwrap()
                .clone()
        };

        // 1003: presence gets 489 (halted), dialog stays Active -> Idle with no presence retries.
        let s1003_p = find_sub("1003", "presence");
        let s1003_d = find_sub("1003", "dialog");
        let _ = ua.receive_message(
            SipMessage::Response(s1003_p.create_response(489, "Bad Event").unwrap()),
            now,
        );
        let mut ok_1003_d = s1003_d.create_response(200, "OK").unwrap();
        ok_1003_d.headers.set("Expires", "600");
        ok_1003_d
            .headers
            .set("To", "<sip:1003@pbx.local>;tag=d1003");
        ua.receive_message(SipMessage::Response(ok_1003_d), now);
        let mut n1003 = make_notify(
            &s1003_d,
            "d1003",
            1,
            "dialog",
            BLF_CONTENT_TYPE,
            br#"<dialog-info version="1" state="full" entity="sip:1003@pbx.local"/>"#,
        );
        n1003.headers.set("From", "<sip:1003@pbx.local>;tag=d1003");
        let evs = ua.receive_message(SipMessage::Request(n1003), now);
        let _ = ua.poll_transmit();
        assert!(evs.iter().any(|e| matches!(
            e,
            UaEvent::BlfUpdated {
                target,
                status: BlfStatus::Idle,
                ..
            } if target == &t_489
        )));

        // 1004: 403 Forbidden -> Unavailable, zero retries even after 200s.
        let s1004_p = find_sub("1004", "presence");
        let s1004_d = find_sub("1004", "dialog");
        let _ = ua.receive_message(
            SipMessage::Response(s1004_p.create_response(403, "Forbidden").unwrap()),
            now,
        );
        let evs = ua.receive_message(
            SipMessage::Response(s1004_d.create_response(403, "Forbidden").unwrap()),
            now,
        );
        assert!(evs.iter().any(|e| matches!(
            e,
            UaEvent::BlfUpdated {
                target,
                status: BlfStatus::Unavailable,
                note: Some(note),
                ..
            } if target == &t_403 && note == "403 Forbidden"
        )));

        // 9999: 404 Not Found -> Unavailable with exponential backoff (60s -> 120s).
        let s9999_p = find_sub("9999", "presence");
        let s9999_d = find_sub("9999", "dialog");
        let _ = ua.receive_message(
            SipMessage::Response(s9999_p.create_response(404, "Not Found").unwrap()),
            now,
        );
        let evs = ua.receive_message(
            SipMessage::Response(s9999_d.create_response(404, "Not Found").unwrap()),
            now,
        );
        assert!(evs.iter().any(|e| matches!(
            e,
            UaEvent::BlfUpdated {
                target,
                status: BlfStatus::Unavailable,
                note: Some(note),
                ..
            } if target == &t_404 && note == "404 Not Found"
        )));

        // At +59s neither 1003 presence, 1004, nor 9999 retries.
        let _ = ua.handle_timeout(now + Duration::from_secs(59));
        let sent_59 = ua.poll_transmit();
        assert!(sent_59.iter().all(|p| {
            let SipMessage::Request(r) = SipMessage::parse(p).unwrap() else {
                return true;
            };
            !matches!(r.uri.user.as_deref(), Some("1004") | Some("9999"))
                && !(r.uri.user.as_deref() == Some("1003")
                    && r.headers.get("Event") == Some("presence"))
        }));

        // At +61s 9999 retries once (step 0 = 60s), while 1004 and 1003 presence remain silent (halted).
        let _ = ua.handle_timeout(now + Duration::from_secs(61));
        let sent_61 = ua.poll_transmit();
        let mut retry_9999_d = None;
        let mut retry_9999_p = None;
        for p in &sent_61 {
            if let Ok(SipMessage::Request(r)) = SipMessage::parse(p) {
                assert_ne!(
                    r.uri.user.as_deref(),
                    Some("1004"),
                    "403 Forbidden must not retry until fresh registration"
                );
                assert!(
                    !(r.uri.user.as_deref() == Some("1003")
                        && r.headers.get("Event") == Some("presence")),
                    "489 Bad Event on presence must halt retries"
                );
                if r.uri.user.as_deref() == Some("9999") {
                    if r.headers.get("Event") == Some("dialog") {
                        retry_9999_d = Some(r);
                    } else if r.headers.get("Event") == Some("presence") {
                        retry_9999_p = Some(r);
                    }
                }
            }
        }
        let r_d = retry_9999_d.expect("expected 9999 dialog retry at +61s");
        let r_p = retry_9999_p.expect("expected 9999 presence retry at +61s");
        let _ = ua.receive_message(
            SipMessage::Response(r_d.create_response(404, "Not Found").unwrap()),
            now + Duration::from_secs(61),
        );
        let _ = ua.receive_message(
            SipMessage::Response(r_p.create_response(404, "Not Found").unwrap()),
            now + Duration::from_secs(61),
        );

        // Next 9999 backoff is 120s (so silent at +125s, retries at +182s).
        let _ = ua.handle_timeout(now + Duration::from_secs(125));
        let sent_125 = ua.poll_transmit();
        assert!(sent_125.iter().all(|p| {
            let SipMessage::Request(r) = SipMessage::parse(p).unwrap() else {
                return true;
            };
            r.uri.user.as_deref() != Some("9999")
                && !(r.uri.user.as_deref() == Some("1003")
                    && r.headers.get("Event") == Some("presence"))
        }));
        let _ = ua.handle_timeout(now + Duration::from_secs(182));
        let sent_182 = ua.poll_transmit();
        assert!(sent_182.iter().any(|p| {
            let SipMessage::Request(r) = SipMessage::parse(p).unwrap() else {
                return false;
            };
            r.uri.user.as_deref() == Some("9999") && r.headers.get("Event") == Some("dialog")
        }));
        assert!(sent_182.iter().all(|p| {
            let SipMessage::Request(r) = SipMessage::parse(p).unwrap() else {
                return true;
            };
            r.uri.user.as_deref() != Some("1004")
                && !(r.uri.user.as_deref() == Some("1003")
                    && r.headers.get("Event") == Some("presence"))
        }));
    }

    fn make_cancel_test_ua() -> UserAgent {
        let registrar = SipUri::parse("sip:10.0.0.1:5060").unwrap();
        let cfg = UaConfig::new("1001", "secret", "pbx.local", registrar, "10.0.0.2", 5060);
        UserAgent::new(cfg)
    }

    fn make_resp_from_req(
        req: &SipRequest,
        code: u16,
        reason: &str,
        to_tag: Option<&str>,
        sdp_body: Option<&str>,
    ) -> SipResponse {
        let mut resp = req.create_response(code, reason).unwrap();
        if let Some(tag) = to_tag {
            let mut to = resp.to().unwrap();
            to.tag = Some(tag.to_string());
            resp.headers.set("To", to.to_string());
        }
        if code == 183 || (200..300).contains(&code) {
            resp.headers
                .set("Contact", "<sip:4499@10.0.0.1:5060>".to_string());
        }
        if let Some(sdp) = sdp_body {
            resp = resp.with_body("application/sdp", sdp.as_bytes().to_vec());
        }
        resp
    }

    const EARLY_ANSWER_SDP: &str = "v=0\r\no=- 1 1 IN IP4 10.0.0.1\r\ns=-\r\nc=IN IP4 10.0.0.1\r\nt=0 0\r\nm=audio 40000 RTP/AVP 0 101\r\na=rtpmap:0 PCMU/8000\r\na=rtpmap:101 telephone-event/8000\r\na=sendrecv\r\n";

    #[test]
    fn cancel_481_with_early_dialog_tag_escalates_to_bye_and_emits_single_terminated() {
        let now = Instant::now();
        let mut ua = make_cancel_test_ua();
        let cid = ua
            .dial(SipUri::parse("sip:4499@pbx.local").unwrap(), 30000, now)
            .unwrap();
        let inv_raw = ua.poll_transmit();
        let SipMessage::Request(inv_req) = SipMessage::parse(&inv_raw[0]).unwrap() else {
            panic!("expected INVITE");
        };

        let r183 = make_resp_from_req(
            &inv_req,
            183,
            "Session Progress",
            Some("rtag-early"),
            Some(EARLY_ANSWER_SDP),
        );
        let _ = ua.receive_datagram(&r183.to_bytes(), now + Duration::from_millis(50));

        ua.hangup(&cid, now + Duration::from_secs(1)).unwrap();
        let cancel_pkts = ua.poll_transmit();
        let SipMessage::Request(cancel_req) = SipMessage::parse(&cancel_pkts[0]).unwrap() else {
            panic!("expected CANCEL");
        };
        assert_eq!(cancel_req.method, Method::Cancel);

        let r481 = make_resp_from_req(
            &cancel_req,
            481,
            "Call/Transaction Does Not Exist",
            None,
            None,
        );
        let events = ua.receive_datagram(&r481.to_bytes(), now + Duration::from_millis(1050));
        assert!(events
            .iter()
            .all(|e| !matches!(e, UaEvent::CallTerminated { .. })));

        let bye_pkts = ua.poll_transmit();
        let SipMessage::Request(bye_req) = SipMessage::parse(&bye_pkts[0]).unwrap() else {
            panic!("expected escalated BYE");
        };
        assert_eq!(bye_req.method, Method::Bye);
        assert_eq!(bye_req.to().unwrap().tag.as_deref(), Some("rtag-early"));

        let r200_bye = make_resp_from_req(&bye_req, 200, "OK", Some("rtag-early"), None);
        let term_events =
            ua.receive_datagram(&r200_bye.to_bytes(), now + Duration::from_millis(1100));
        let term_count = term_events
            .iter()
            .filter(|e| matches!(e, UaEvent::CallTerminated { call_id, .. } if call_id == &cid))
            .count();
        assert_eq!(term_count, 1);

        // Ensure subsequent timeout ticks emit zero duplicate CallTerminated events.
        let late_events = ua.handle_timeout(now + Duration::from_secs(40));
        assert!(late_events
            .iter()
            .all(|e| !matches!(e, UaEvent::CallTerminated { .. })));
    }

    #[test]
    fn cancel_481_without_remote_tag_terminates_immediately() {
        let now = Instant::now();
        let mut ua = make_cancel_test_ua();
        let cid = ua
            .dial(SipUri::parse("sip:4499@pbx.local").unwrap(), 30000, now)
            .unwrap();
        let inv_raw = ua.poll_transmit();
        let SipMessage::Request(inv_req) = SipMessage::parse(&inv_raw[0]).unwrap() else {
            panic!("expected INVITE");
        };

        let r100 = make_resp_from_req(&inv_req, 100, "Trying", None, None);
        let _ = ua.receive_datagram(&r100.to_bytes(), now + Duration::from_millis(20));

        ua.hangup(&cid, now + Duration::from_millis(100)).unwrap();
        let cancel_pkts = ua.poll_transmit();
        let SipMessage::Request(cancel_req) = SipMessage::parse(&cancel_pkts[0]).unwrap() else {
            panic!("expected CANCEL");
        };

        let r481 = make_resp_from_req(
            &cancel_req,
            481,
            "Call/Transaction Does Not Exist",
            None,
            None,
        );
        let events = ua.receive_datagram(&r481.to_bytes(), now + Duration::from_millis(150));
        assert!(
            ua.poll_transmit().is_empty(),
            "must not send BYE without remote tag"
        );
        assert!(events.iter().any(|e| matches!(
            e,
            UaEvent::CallTerminated {
                call_id,
                status_code: Some(487),
                ..
            } if call_id == &cid
        )));
    }

    #[test]
    fn cancel_200_ok_without_487_escalates_after_short_grace_and_terminates_once() {
        let now = Instant::now();
        let mut ua = make_cancel_test_ua();
        let cid = ua
            .dial(SipUri::parse("sip:4499@pbx.local").unwrap(), 30000, now)
            .unwrap();
        let inv_raw = ua.poll_transmit();
        let SipMessage::Request(inv_req) = SipMessage::parse(&inv_raw[0]).unwrap() else {
            panic!("expected INVITE");
        };

        let r183 = make_resp_from_req(
            &inv_req,
            183,
            "Session Progress",
            Some("rtag-grace"),
            Some(EARLY_ANSWER_SDP),
        );
        let _ = ua.receive_datagram(&r183.to_bytes(), now + Duration::from_millis(50));

        ua.hangup(&cid, now + Duration::from_secs(1)).unwrap();
        let cancel_pkts = ua.poll_transmit();
        let SipMessage::Request(cancel_req) = SipMessage::parse(&cancel_pkts[0]).unwrap() else {
            panic!("expected CANCEL");
        };

        let r200_cancel = make_resp_from_req(&cancel_req, 200, "OK", Some("rtag-grace"), None);
        let evs = ua.receive_datagram(&r200_cancel.to_bytes(), now + Duration::from_millis(1050));
        assert!(evs
            .iter()
            .all(|e| !matches!(e, UaEvent::CallTerminated { .. })));

        // Advance past 8 * T1 (4 s) grace window without receiving 487: expect escalated BYE.
        let evs_grace = ua.handle_timeout(now + Duration::from_millis(5100));
        assert!(evs_grace
            .iter()
            .all(|e| !matches!(e, UaEvent::CallTerminated { .. })));
        let bye_pkts = ua.poll_transmit();
        assert!(bye_pkts.iter().any(|p| matches!(
            SipMessage::parse(p),
            Ok(SipMessage::Request(r)) if r.method == Method::Bye
        )));

        // Advance past BYE grace window (another 4 s) with no server reply: terminates cleanly at ~9 s (far below 32 s).
        let evs_done = ua.handle_timeout(now + Duration::from_millis(9200));
        let term_count = evs_done
            .iter()
            .filter(|e| matches!(e, UaEvent::CallTerminated { call_id, status_code: Some(487), .. } if call_id == &cid))
            .count();
        assert_eq!(term_count, 1);

        let evs_later = ua.handle_timeout(now + Duration::from_secs(60));
        assert!(evs_later
            .iter()
            .all(|e| !matches!(e, UaEvent::CallTerminated { .. })));
    }

    #[test]
    fn hangup_before_100_trying_defers_cancel_until_first_provisional() {
        let now = Instant::now();
        let mut ua = make_cancel_test_ua();
        let cid = ua
            .dial(SipUri::parse("sip:4499@pbx.local").unwrap(), 30000, now)
            .unwrap();
        let inv_raw = ua.poll_transmit();
        let SipMessage::Request(inv_req) = SipMessage::parse(&inv_raw[0]).unwrap() else {
            panic!("expected INVITE");
        };

        // RFC 3261 §9.1: hangup before any 1xx must defer CANCEL until a 1xx arrives and keep INVITE alive.
        ua.hangup(&cid, now + Duration::from_millis(50)).unwrap();
        assert!(ua.poll_transmit().is_empty());

        let _ = ua.handle_timeout(now + Duration::from_millis(600));
        let retx = ua.poll_transmit();
        assert!(
            retx.iter().any(|p| matches!(
                SipMessage::parse(p),
                Ok(SipMessage::Request(r)) if r.method == Method::Invite
            )),
            "INVITE must continue retransmitting until 1xx arrives"
        );

        let r100 = make_resp_from_req(&inv_req, 100, "Trying", None, None);
        let _ = ua.receive_datagram(&r100.to_bytes(), now + Duration::from_millis(650));
        let cancel_pkts = ua.poll_transmit();
        assert!(cancel_pkts.iter().any(|p| matches!(
            SipMessage::parse(p),
            Ok(SipMessage::Request(r)) if r.method == Method::Cancel
        )));
    }

    #[test]
    fn rfc3428_outbound_message_formats_headers_handles_401_and_status_mapping() {
        let now = Instant::now();
        let registrar = SipUri::parse("sip:pbx.local:5060").unwrap();
        let cfg = UaConfig::new(
            "1001",
            "secret1001",
            "pbx.local",
            registrar,
            "127.0.0.1",
            5070,
        );
        let mut ua = UserAgent::new(cfg);
        let target = SipUri::parse("sip:1002@pbx.local").unwrap();
        let body = "Код: 4821 — тест";
        ua.send_message("m-1", target.clone(), body, None, now)
            .unwrap();

        let pkts = ua.poll_transmit();
        assert_eq!(pkts.len(), 1);
        let SipMessage::Request(req1) = SipMessage::parse(&pkts[0]).unwrap() else {
            panic!("expected SIP MESSAGE request");
        };
        assert_eq!(req1.method, Method::Message);
        assert!(req1.to().unwrap().tag.is_none());
        assert!(req1.from().unwrap().tag.is_some());
        assert!(req1.headers.get("Contact").is_none());
        assert!(req1.headers.get("Allow").unwrap().contains("MESSAGE"));
        assert_eq!(
            req1.headers.get("Content-Type"),
            Some(DEFAULT_MESSAGE_CONTENT_TYPE)
        );
        assert_eq!(
            req1.headers.get("Content-Length"),
            Some(body.len().to_string().as_str())
        );
        assert_eq!(std::str::from_utf8(&req1.body).unwrap(), body);

        let mut r401 = make_resp_from_req(&req1, 401, "Unauthorized", Some("t1"), None);
        r401.headers.set(
            "WWW-Authenticate",
            "Digest realm=\"pbx.local\", nonce=\"abc123\", algorithm=MD5",
        );
        assert!(ua
            .receive_datagram(&r401.to_bytes(), now + Duration::from_millis(20))
            .is_empty());
        let pkts2 = ua.poll_transmit();
        assert_eq!(pkts2.len(), 1);
        let SipMessage::Request(req2) = SipMessage::parse(&pkts2[0]).unwrap() else {
            panic!("expected authenticated SIP MESSAGE retry");
        };
        assert_eq!(req2.cseq().unwrap().seq, 2);
        assert_ne!(
            req2.top_via().unwrap().branch,
            req1.top_via().unwrap().branch
        );
        assert_eq!(req2.call_id().unwrap(), req1.call_id().unwrap());
        assert!(req2.headers.get("Authorization").is_some());

        let r202 = make_resp_from_req(&req2, 202, "Accepted", Some("t2"), None);
        let evs = ua.receive_datagram(&r202.to_bytes(), now + Duration::from_millis(40));
        assert!(evs.iter().any(|e| matches!(
            e,
            UaEvent::MessageStatus {
                message_id,
                status: MessageDeliveryStatus::Accepted,
                status_code: Some(202),
                ..
            } if message_id == "m-1"
        )));

        // Verify 200 OK maps to Delivered.
        ua.send_message("m-2", target, "ok", None, now + Duration::from_millis(60))
            .unwrap();
        let pkts3 = ua.poll_transmit();
        let SipMessage::Request(req3) = SipMessage::parse(&pkts3[0]).unwrap() else {
            panic!("expected second SIP MESSAGE");
        };
        let r200 = make_resp_from_req(&req3, 200, "OK", Some("t3"), None);
        let evs2 = ua.receive_datagram(&r200.to_bytes(), now + Duration::from_millis(80));
        assert!(evs2.iter().any(|e| matches!(
            e,
            UaEvent::MessageStatus {
                message_id,
                status: MessageDeliveryStatus::Delivered,
                status_code: Some(200),
                ..
            } if message_id == "m-2"
        )));
    }

    #[test]
    fn rfc3428_udp_1300_byte_limit_enforced_while_tcp_allows_larger_body() {
        let now = Instant::now();
        let registrar = SipUri::parse("sip:pbx.local:5060").unwrap();
        let target = SipUri::parse("sip:1002@pbx.local").unwrap();
        let big_body = "a".repeat(1250);

        let udp_ua = UaConfig::new(
            "1001",
            "secret",
            "pbx.local",
            registrar.clone(),
            "127.0.0.1",
            5070,
        );
        let mut ua_udp = UserAgent::new(udp_ua);
        assert!(matches!(
            ua_udp.send_message("too-big", target.clone(), &big_body, None, now),
            Err(SipError::ParseError(_))
        ));
        assert!(ua_udp.poll_transmit().is_empty());

        let tcp_cfg = UaConfig::new("1001", "secret", "pbx.local", registrar, "127.0.0.1", 5070)
            .with_transport(SipTransport::Tcp);
        let mut ua_tcp = UserAgent::new(tcp_cfg);
        assert!(ua_tcp
            .send_message("big-tcp", target, &big_body, None, now)
            .is_ok());
        assert_eq!(ua_tcp.poll_transmit().len(), 1);
    }

    #[test]
    fn rfc3428_per_target_udp_queue_serializes_same_peer_across_auth_retry() {
        let now = Instant::now();
        let registrar = SipUri::parse("sip:pbx.local:5060").unwrap();
        let cfg = UaConfig::new(
            "1001",
            "secret1001",
            "pbx.local",
            registrar,
            "127.0.0.1",
            5070,
        );
        let mut ua = UserAgent::new(cfg);
        let t_1002_a = SipUri::parse("sip:1002@pbx.local").unwrap();
        let t_1002_b = SipUri::parse("sip:1002@PBX.LOCAL").unwrap();
        let t_1003 = SipUri::parse("sip:1003@pbx.local").unwrap();

        ua.send_message("q-1", t_1002_a, "first", None, now)
            .unwrap();
        ua.send_message("q-2", t_1002_b, "second", None, now)
            .unwrap();
        // Different target must transmit immediately without waiting for 1002.
        ua.send_message("q-other", t_1003, "other", None, now)
            .unwrap();

        let initial = ua.poll_transmit();
        assert_eq!(initial.len(), 2, "expected q-1 and q-other only");
        let SipMessage::Request(req1) = SipMessage::parse(&initial[0]).unwrap() else {
            panic!("expected MESSAGE");
        };
        assert_eq!(std::str::from_utf8(&req1.body).unwrap(), "first");

        // 401 retry must keep q-2 queued until q-1 reaches a terminal response.
        let mut r401 = make_resp_from_req(&req1, 401, "Unauthorized", Some("auth-tag"), None);
        r401.headers.set(
            "WWW-Authenticate",
            "Digest realm=\"pbx.local\", nonce=\"n1\", algorithm=MD5",
        );
        let _ = ua.receive_datagram(&r401.to_bytes(), now + Duration::from_millis(10));
        let retry_pkts = ua.poll_transmit();
        assert_eq!(retry_pkts.len(), 1);
        let SipMessage::Request(req1_auth) = SipMessage::parse(&retry_pkts[0]).unwrap() else {
            panic!("expected authenticated retry");
        };
        assert_eq!(std::str::from_utf8(&req1_auth.body).unwrap(), "first");

        // Completing q-1 with 200 OK must release q-2 immediately.
        let r200 = make_resp_from_req(&req1_auth, 200, "OK", Some("done-tag"), None);
        let evs = ua.receive_datagram(&r200.to_bytes(), now + Duration::from_millis(20));
        assert!(evs.iter().any(
            |e| matches!(e, UaEvent::MessageStatus { message_id, .. } if message_id == "q-1")
        ));
        let released = ua.poll_transmit();
        assert_eq!(released.len(), 1);
        let SipMessage::Request(req2) = SipMessage::parse(&released[0]).unwrap() else {
            panic!("expected queued q-2 MESSAGE");
        };
        assert_eq!(std::str::from_utf8(&req2.body).unwrap(), "second");
    }

    #[test]
    fn rfc3428_inbound_message_dedup_415_and_disabled_405() {
        let now = Instant::now();
        let registrar = SipUri::parse("sip:pbx.local:5060").unwrap();
        let cfg = UaConfig::new(
            "1002",
            "secret1002",
            "pbx.local",
            registrar.clone(),
            "127.0.0.1",
            5072,
        );
        let mut ua = UserAgent::new(cfg);

        let build_in = |branch: &str, ctype: &str, body: &str| {
            let mut req = SipRequest::new(
                Method::Message,
                SipUri::parse("sip:1002@127.0.0.1:5072").unwrap(),
            )
            .with_body(ctype, body.as_bytes().to_vec());
            req.headers
                .add("Via", format!("SIP/2.0/UDP 10.0.0.9:5060;branch={branch}"));
            req.headers
                .set("From", "\"Nova\" <sip:pbx@pbx.local>;tag=srv1");
            req.headers.set("To", "<sip:1002@pbx.local>");
            req.headers.set("Call-ID", format!("in-msg-{branch}"));
            req.headers.set("CSeq", "1 MESSAGE");
            req.headers.set("Max-Forwards", "70");
            req
        };

        let msg_ok = build_in("z9hG4bK-msg-1", "text/plain; charset=UTF-8", "Код: 4821");
        let evs1 = ua.receive_datagram(&msg_ok.to_bytes(), now);
        assert_eq!(evs1.len(), 1);
        assert!(matches!(
            &evs1[0],
            UaEvent::MessageReceived { body, call_id: None, .. } if body == "Код: 4821"
        ));
        let tx1 = ua.poll_transmit();
        assert_eq!(tx1.len(), 1);
        let SipMessage::Response(resp1) = SipMessage::parse(&tx1[0]).unwrap() else {
            panic!("expected 200 OK");
        };
        assert_eq!(resp1.status_code, 200);
        assert!(resp1.to().unwrap().tag.is_some());

        // Retransmit with same Via branch must resend cached 200 OK without duplicating event.
        let evs_dup = ua.receive_datagram(&msg_ok.to_bytes(), now + Duration::from_millis(500));
        assert!(evs_dup.is_empty());
        let tx_dup = ua.poll_transmit();
        assert_eq!(tx_dup.len(), 1);

        // Unsupported Content-Type returns 415 with Accept: text/plain.
        let msg_xml = build_in("z9hG4bK-msg-2", "application/xml", "<ping/>");
        let evs_xml = ua.receive_datagram(&msg_xml.to_bytes(), now + Duration::from_secs(1));
        assert!(evs_xml.is_empty());
        let tx_xml = ua.poll_transmit();
        let SipMessage::Response(resp_xml) = SipMessage::parse(&tx_xml[0]).unwrap() else {
            panic!("expected 415");
        };
        assert_eq!(resp_xml.status_code, 415);
        assert_eq!(resp_xml.headers.get("Accept"), Some("text/plain"));

        // Disabled messaging omits MESSAGE from Allow and replies 405 Method Not Allowed.
        let cfg_off = UaConfig::new(
            "1002",
            "secret1002",
            "pbx.local",
            registrar,
            "127.0.0.1",
            5074,
        )
        .with_messaging(false);
        assert!(!cfg_off.allow_methods_header().contains("MESSAGE"));
        let mut ua_off = UserAgent::new(cfg_off);
        let evs_off = ua_off.receive_datagram(&msg_ok.to_bytes(), now);
        assert!(evs_off.is_empty());
        let tx_off = ua_off.poll_transmit();
        let SipMessage::Response(resp_off) = SipMessage::parse(&tx_off[0]).unwrap() else {
            panic!("expected 405");
        };
        assert_eq!(resp_off.status_code, 405);
        assert!(!resp_off.headers.get("Allow").unwrap().contains("MESSAGE"));
    }
}
