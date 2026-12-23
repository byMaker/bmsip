//! MODULE_CONTRACT: SIP/2.0 wire-format model (methods, URIs, typed/raw headers, MWI, RFC 4235 dialog-info & RFC 3863/4480 PIDF payloads, requests, responses, stream framing).
//! INVARIANTS: Case-insensitive header lookup, compact header normalization, CRLF header folding/unfolding, panic-free parsing.
//! RFC_REFS: RFC 3261 Sections 7, 18, 19, 20; RFC 3262; RFC 3323; RFC 3325; RFC 3326; RFC 3581; RFC 3842; RFC 3856; RFC 3863; RFC 3891; RFC 4028; RFC 4235; RFC 4480; RFC 5359 Section 2.16; RFC 5626; RFC 5922.

pub mod dialog_info;
pub mod framer;
pub mod headers;
pub mod message;
pub mod method;
pub mod mwi;
pub mod pidf;
pub mod uri;

pub use dialog_info::{
    BlfDialogEntry, BlfDialogState, BlfDirection, BlfStatus, DialogInfoDocument, DialogInfoState,
    BLF_CONTENT_TYPE, BLF_EVENT_PACKAGE, MAX_DIALOG_ENTRIES, MAX_DIALOG_INFO_BYTES,
};

pub use framer::{
    SipStreamFramer, SipTransport, StreamFrame, StreamWriteQueue, MAX_SIP_STREAM_BUFFER,
    RFC5626_KEEPALIVE_PING, RFC5626_KEEPALIVE_PONG,
};
pub use headers::{
    CSeq, CallerIdentity, Header, Headers, NameAddr, RAck, ReasonHeader, ReplacesHeader,
    SessionExpires, SessionRefresher, Via,
};
pub use message::{SipMessage, SipRequest, SipResponse};
pub use method::Method;
pub use mwi::{
    MessageCounts, MessageSummary, MAX_MESSAGE_SUMMARY_BYTES, MWI_CONTENT_TYPE, MWI_EVENT_PACKAGE,
};
pub use pidf::{
    PidfDocument, PresenceActivity, PresenceBasicState, MAX_PIDF_BYTES, PIDF_CONTENT_TYPE,
    PRESENCE_ACCEPT_HEADER, PRESENCE_EVENT_PACKAGE, XPIDF_CONTENT_TYPE,
};
pub use uri::{SipScheme, SipUri, UriParam};
