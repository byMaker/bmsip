//! MODULE_CONTRACT: Zero-dependency RFC 4235 `application/dialog-info+xml` parser and BLF state aggregator (`DialogInfoDocument`, `BlfDialogEntry`, `BlfStatus`).
//! INVARIANTS: `#![forbid(unsafe_code)]`; zero external dependencies; bounded input (`<= 32 KiB`, `<= 32` dialogs); panic-free XML tokenization and entity decoding.
//! RFC_REFS: RFC 4235 Sections 3, 4; RFC 3891 Section 3; RFC 5359 Section 2.16.

use std::fmt;

use crate::error::SipError;
use crate::sip::headers::ReplacesHeader;

/// Standard SIP event package token for RFC 4235 dialog state / Busy Lamp Field.
pub const BLF_EVENT_PACKAGE: &str = "dialog";

/// Standard MIME media type for RFC 4235 dialog-info XML notifications.
pub const BLF_CONTENT_TYPE: &str = "application/dialog-info+xml";

/// Upper bound enforced on incoming `application/dialog-info+xml` payloads (`32 KiB`).
pub const MAX_DIALOG_INFO_BYTES: usize = 32 * 1024;

/// Maximum `<dialog>` entries retained from a single RFC 4235 notification document.
pub const MAX_DIALOG_ENTRIES: usize = 32;

/// RFC 4235 §4.1 document snapshot mode (`full` vs. `partial`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum DialogInfoState {
    #[default]
    Full,
    Partial,
}

/// RFC 4235 §4.1.2 dialog initiation direction relative to the monitored entity.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BlfDirection {
    Initiator,
    Recipient,
}

/// RFC 4235 §4.1.2 `<state>` element values for a tracked SIP dialog.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BlfDialogState {
    Trying,
    Proceeding,
    Early,
    Confirmed,
    Terminated,
}

/// High-level Busy Lamp Field indicator derived from one or more active dialogs and companion presence.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum BlfStatus {
    Idle,
    Ringing,
    Busy,
    #[default]
    Offline,
    /// PBX denied or rejected subscription (`403`, `404` missing hint in `subscribe_context`, `603`, `rejected`/`noresource`).
    Unavailable,
}

impl BlfStatus {
    /// Canonical lowercase status label used by FFI, CLI logs, and UI badges.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Idle => "idle",
            Self::Ringing => "ringing",
            Self::Busy => "busy",
            Self::Offline => "offline",
            Self::Unavailable => "unavailable",
        }
    }
}

impl fmt::Display for BlfStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Single `<dialog>` entry parsed from an RFC 4235 `application/dialog-info+xml` document.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlfDialogEntry {
    pub id: String,
    pub call_id: Option<String>,
    pub local_tag: Option<String>,
    pub remote_tag: Option<String>,
    pub direction: Option<BlfDirection>,
    pub state: BlfDialogState,
    pub remote_uri: Option<String>,
    pub remote_display: Option<String>,
    pub remote_target: Option<String>,
}

impl BlfDialogEntry {
    /// Builds an RFC 3891 / RFC 5359 §2.16 `Replaces` header for directed pickup when this
    /// entry represents an inbound ringing (`early`) dialog with complete dialog identifiers.
    pub fn pickup_replaces(&self) -> Option<ReplacesHeader> {
        if self.state != BlfDialogState::Early || self.direction == Some(BlfDirection::Initiator) {
            return None;
        }
        let call_id = self
            .call_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())?;
        let local_tag = self
            .local_tag
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())?;
        let remote_tag = self
            .remote_tag
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())?;

        // Per RFC 5359 §2.16, `to-tag` matches the peer/remote tag and `from-tag` matches the
        // monitored callee's `local-tag`, constrained with `;early-only`.
        Some(ReplacesHeader::new(call_id, remote_tag, local_tag).with_early_only(true))
    }
}

/// Parsed RFC 4235 `<dialog-info>` notification body.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct DialogInfoDocument {
    pub version: u32,
    pub state: DialogInfoState,
    pub entity: String,
    pub dialogs: Vec<BlfDialogEntry>,
}

impl DialogInfoDocument {
    /// Parses an `application/dialog-info+xml` payload into [`DialogInfoDocument`].
    pub fn parse(body: &[u8]) -> Result<Self, SipError> {
        if body.len() > MAX_DIALOG_INFO_BYTES {
            return Err(SipError::ParseError(format!(
                "dialog-info body exceeds {MAX_DIALOG_INFO_BYTES} byte limit ({} bytes)",
                body.len()
            )));
        }
        let raw = std::str::from_utf8(body)
            .map_err(|e| SipError::ParseError(format!("non-UTF-8 dialog-info XML: {e}")))?;
        parse_dialog_info_xml(raw)
    }

    /// Computes aggregate [`BlfStatus`] and selects the highest-priority dialog entry (if any).
    ///
    /// Priority: inbound/unspecified `Early` (`Ringing`) > active/outbound `Busy` > `Idle`.
    pub fn aggregate_dialogs(dialogs: &[BlfDialogEntry]) -> (BlfStatus, Option<&BlfDialogEntry>) {
        if let Some(ringing) = dialogs.iter().find(|d| {
            d.state == BlfDialogState::Early && d.direction != Some(BlfDirection::Initiator)
        }) {
            return (BlfStatus::Ringing, Some(ringing));
        }

        if let Some(busy) = dialogs.iter().find(|d| {
            matches!(
                d.state,
                BlfDialogState::Confirmed | BlfDialogState::Trying | BlfDialogState::Proceeding
            ) || (d.state == BlfDialogState::Early && d.direction == Some(BlfDirection::Initiator))
        }) {
            return (BlfStatus::Busy, Some(busy));
        }

        (BlfStatus::Idle, None)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ParticipantScope {
    None,
    Local,
    Remote,
}

#[derive(Debug, Default)]
struct PendingDialog {
    id: String,
    call_id: Option<String>,
    local_tag: Option<String>,
    remote_tag: Option<String>,
    direction: Option<BlfDirection>,
    state: Option<BlfDialogState>,
    remote_uri: Option<String>,
    remote_display: Option<String>,
    remote_target: Option<String>,
}

impl PendingDialog {
    fn into_entry(self) -> Option<BlfDialogEntry> {
        let state = self.state?;
        Some(BlfDialogEntry {
            id: self.id,
            call_id: self.call_id,
            local_tag: self.local_tag,
            remote_tag: self.remote_tag,
            direction: self.direction,
            state,
            remote_uri: self.remote_uri,
            remote_display: self.remote_display,
            remote_target: self.remote_target,
        })
    }
}

pub(crate) fn strip_xml_ns(name: &str) -> &str {
    match name.rsplit_once(':') {
        Some((_, local)) => local,
        None => name,
    }
}

fn parse_direction(raw: &str) -> Option<BlfDirection> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "initiator" => Some(BlfDirection::Initiator),
        "recipient" => Some(BlfDirection::Recipient),
        _ => None,
    }
}

fn parse_dialog_state(raw: &str) -> Option<BlfDialogState> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "trying" => Some(BlfDialogState::Trying),
        "proceeding" => Some(BlfDialogState::Proceeding),
        "early" => Some(BlfDialogState::Early),
        "confirmed" => Some(BlfDialogState::Confirmed),
        "terminated" => Some(BlfDialogState::Terminated),
        _ => None,
    }
}

fn parse_dialog_info_xml(raw: &str) -> Result<DialogInfoDocument, SipError> {
    let text = raw.strip_prefix('\u{feff}').unwrap_or(raw);
    let bytes = text.as_bytes();
    let len = bytes.len();
    let mut pos = 0usize;

    let mut found_root = false;
    let mut doc = DialogInfoDocument::default();
    let mut in_root = false;
    let mut current_dialog: Option<PendingDialog> = None;
    let mut scope = ParticipantScope::None;
    let mut capture_tag: Option<String> = None;
    let mut text_buf = String::new();

    while pos < len {
        if bytes[pos] == b'<' {
            if text[pos..].starts_with("<![CDATA[") {
                let Some(end_rel) = text[pos + 9..].find("]]>") else {
                    return Err(SipError::ParseError(
                        "unterminated CDATA section in dialog-info".to_string(),
                    ));
                };
                if capture_tag.is_some() {
                    text_buf.push_str(&text[pos + 9..pos + 9 + end_rel]);
                }
                pos += 9 + end_rel + 3;
                continue;
            }

            // Flush accumulated character data before the next tag starts if capturing an element text.
            if let (Some(tag_name), Some(ref mut dlg)) =
                (capture_tag.as_deref(), &mut current_dialog)
            {
                let val = unescape_xml(text_buf.trim());
                if tag_name == "state" {
                    if let Some(st) = parse_dialog_state(&val) {
                        dlg.state = Some(st);
                    }
                } else if tag_name == "identity"
                    && scope == ParticipantScope::Remote
                    && !val.is_empty()
                {
                    dlg.remote_uri = Some(val);
                }
            }
            capture_tag = None;
            text_buf.clear();

            if text[pos..].starts_with("<!--") {
                let Some(end_rel) = text[pos + 4..].find("-->") else {
                    return Err(SipError::ParseError(
                        "unterminated XML comment in dialog-info".to_string(),
                    ));
                };
                pos += 4 + end_rel + 3;
                continue;
            }
            if text[pos..].starts_with("<?") {
                let Some(end_rel) = text[pos + 2..].find("?>") else {
                    return Err(SipError::ParseError(
                        "unterminated XML prolog in dialog-info".to_string(),
                    ));
                };
                pos += 2 + end_rel + 2;
                continue;
            }

            let Some(close_idx) = find_tag_end(text, pos + 1) else {
                return Err(SipError::ParseError(
                    "unterminated XML tag in dialog-info".to_string(),
                ));
            };
            let inside = text[pos + 1..close_idx].trim();
            pos = close_idx + 1;

            if inside.is_empty() {
                continue;
            }
            if let Some(closing) = inside.strip_prefix('/') {
                let local_name = strip_xml_ns(closing.trim()).to_ascii_lowercase();
                match local_name.as_str() {
                    "dialog-info" => in_root = false,
                    "dialog" => {
                        if let Some(dlg) = current_dialog.take() {
                            if doc.dialogs.len() < MAX_DIALOG_ENTRIES {
                                if let Some(entry) = dlg.into_entry() {
                                    doc.dialogs.push(entry);
                                }
                            }
                        }
                        scope = ParticipantScope::None;
                    }
                    "local" | "remote" => scope = ParticipantScope::None,
                    _ => {}
                }
                continue;
            }

            let self_closing = inside.ends_with('/');
            let tag_body = if self_closing {
                inside[..inside.len() - 1].trim_end()
            } else {
                inside
            };

            let (raw_name, attr_str) = split_tag_name_and_attrs(tag_body);
            let local_name = strip_xml_ns(raw_name).to_ascii_lowercase();
            let attrs = parse_xml_attributes(attr_str);

            match local_name.as_str() {
                "dialog-info" => {
                    found_root = true;
                    in_root = !self_closing;
                    for (k, v) in &attrs {
                        match k.as_str() {
                            "version" => {
                                doc.version = v.trim().parse::<u32>().map_err(|_| {
                                    SipError::ParseError(format!(
                                        "invalid dialog-info version '{v}'"
                                    ))
                                })?;
                            }
                            "state" => {
                                doc.state = match v.trim().to_ascii_lowercase().as_str() {
                                    "full" => DialogInfoState::Full,
                                    "partial" => DialogInfoState::Partial,
                                    other => {
                                        return Err(SipError::ParseError(format!(
                                            "invalid dialog-info state '{other}'"
                                        )));
                                    }
                                };
                            }
                            "entity" => doc.entity = v.clone(),
                            _ => {}
                        }
                    }
                }
                "dialog" if in_root => {
                    let mut pending = PendingDialog::default();
                    for (k, v) in &attrs {
                        match k.as_str() {
                            "id" => pending.id = v.clone(),
                            "call-id" if !v.trim().is_empty() => pending.call_id = Some(v.clone()),
                            "local-tag" if !v.trim().is_empty() => {
                                pending.local_tag = Some(v.clone());
                            }
                            "remote-tag" if !v.trim().is_empty() => {
                                pending.remote_tag = Some(v.clone());
                            }
                            "direction" => pending.direction = parse_direction(v),
                            _ => {}
                        }
                    }
                    if !self_closing {
                        current_dialog = Some(pending);
                    }
                    scope = ParticipantScope::None;
                }
                "local" if current_dialog.is_some() && !self_closing => {
                    scope = ParticipantScope::Local;
                }
                "remote" if current_dialog.is_some() && !self_closing => {
                    scope = ParticipantScope::Remote;
                }
                "state" if current_dialog.is_some() && scope == ParticipantScope::None => {
                    if !self_closing {
                        capture_tag = Some("state".to_string());
                    }
                }
                "identity" if current_dialog.is_some() && scope == ParticipantScope::Remote => {
                    if let Some(ref mut dlg) = current_dialog {
                        for (k, v) in &attrs {
                            if (k == "display" || k == "display-name") && !v.trim().is_empty() {
                                dlg.remote_display = Some(v.trim().to_string());
                            }
                        }
                    }
                    if !self_closing {
                        capture_tag = Some("identity".to_string());
                    }
                }
                "target" if current_dialog.is_some() && scope == ParticipantScope::Remote => {
                    if let Some(ref mut dlg) = current_dialog {
                        for (k, v) in &attrs {
                            if k == "uri" && !v.trim().is_empty() {
                                dlg.remote_target = Some(v.trim().to_string());
                            }
                        }
                    }
                }
                _ => {}
            }
        } else {
            let next_lt = text[pos..].find('<').map_or(len, |rel| pos + rel);
            if capture_tag.is_some() {
                text_buf.push_str(&text[pos..next_lt]);
            }
            pos = next_lt;
        }
    }

    if !found_root {
        return Err(SipError::ParseError(
            "missing <dialog-info> root element".to_string(),
        ));
    }

    Ok(doc)
}

pub(crate) fn find_tag_end(text: &str, mut idx: usize) -> Option<usize> {
    let bytes = text.as_bytes();
    let mut quote: Option<u8> = None;
    while idx < bytes.len() {
        let b = bytes[idx];
        match quote {
            Some(q) => {
                if b == q {
                    quote = None;
                }
            }
            None => {
                if b == b'"' || b == b'\'' {
                    quote = Some(b);
                } else if b == b'>' {
                    return Some(idx);
                }
            }
        }
        idx += 1;
    }
    None
}

pub(crate) fn split_tag_name_and_attrs(tag_body: &str) -> (&str, &str) {
    match tag_body.find(|c: char| c.is_ascii_whitespace()) {
        Some(idx) => (&tag_body[..idx], tag_body[idx..].trim_start()),
        None => (tag_body, ""),
    }
}

pub(crate) fn parse_xml_attributes(mut input: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    loop {
        input = input.trim_start();
        if input.is_empty() {
            break;
        }
        let Some(eq_idx) = input.find('=') else {
            break;
        };
        let raw_key = input[..eq_idx].trim();
        let after_eq = input[eq_idx + 1..].trim_start();
        let Some(quote_char) = after_eq.chars().next().filter(|&c| c == '"' || c == '\'') else {
            break;
        };
        let rest = &after_eq[quote_char.len_utf8()..];
        let Some(end_quote) = rest.find(quote_char) else {
            break;
        };
        let raw_val = &rest[..end_quote];
        let local_key = strip_xml_ns(raw_key).to_ascii_lowercase();
        out.push((local_key, unescape_xml(raw_val)));
        input = &rest[end_quote + quote_char.len_utf8()..];
    }
    out
}

pub(crate) fn unescape_xml(input: &str) -> String {
    if !input.contains('&') {
        return input.to_string();
    }
    let mut out = String::with_capacity(input.len());
    let mut rest = input;
    while let Some(amp_idx) = rest.find('&') {
        out.push_str(&rest[..amp_idx]);
        let after_amp = &rest[amp_idx + 1..];
        if let Some(semi_idx) = after_amp.find(';') {
            let entity = &after_amp[..semi_idx];
            match entity {
                "amp" => out.push('&'),
                "lt" => out.push('<'),
                "gt" => out.push('>'),
                "quot" => out.push('"'),
                "apos" => out.push('\''),
                _ => {
                    if let Some(decoded) = decode_numeric_entity(entity) {
                        out.push(decoded);
                    } else {
                        out.push('&');
                        out.push_str(entity);
                        out.push(';');
                    }
                }
            }
            rest = &after_amp[semi_idx + 1..];
        } else {
            out.push('&');
            rest = after_amp;
            break;
        }
    }
    out.push_str(rest);
    out
}

fn decode_numeric_entity(entity: &str) -> Option<char> {
    let hex_or_dec = entity.strip_prefix('#')?;
    let code = if let Some(hex) = hex_or_dec
        .strip_prefix('x')
        .or_else(|| hex_or_dec.strip_prefix('X'))
    {
        u32::from_str_radix(hex, 16).ok()?
    } else {
        hex_or_dec.parse::<u32>().ok()?
    };
    char::from_u32(code)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_asterisk_minimal_dialog_info_and_aggregates_ringing() {
        let xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<dialog-info xmlns="urn:ietf:params:xml:ns:dialog-info" version="3" state="full" entity="sip:1002@172.20.0.10">
  <dialog id="1002" direction="recipient">
    <state>early</state>
  </dialog>
</dialog-info>"#;

        let doc = DialogInfoDocument::parse(xml.as_bytes()).expect("parse asterisk XML");
        assert_eq!(doc.version, 3);
        assert_eq!(doc.state, DialogInfoState::Full);
        assert_eq!(doc.entity, "sip:1002@172.20.0.10");
        assert_eq!(doc.dialogs.len(), 1);
        assert_eq!(doc.dialogs[0].direction, Some(BlfDirection::Recipient));
        assert_eq!(doc.dialogs[0].state, BlfDialogState::Early);
        assert_eq!(doc.dialogs[0].pickup_replaces(), None);

        let (status, active) = DialogInfoDocument::aggregate_dialogs(&doc.dialogs);
        assert_eq!(status, BlfStatus::Ringing);
        assert_eq!(active.map(|d| d.id.as_str()), Some("1002"));
    }

    #[test]
    fn parses_full_rfc4235_dialog_info_with_remote_identity_and_replaces() {
        let xml = r#"<?xml version='1.0'?>
<!-- Ringing dialog notification -->
<di:dialog-info xmlns:di='urn:ietf:params:xml:ns:dialog-info' version='7' state='partial' entity='sip:1002@pbx.example'>
  <di:dialog id='dlg-1' call-id='cid-987@10.0.0.1' local-tag='ltag-1002' remote-tag='rtag-1001' direction='recipient'>
    <di:state>early</di:state>
    <di:local>
      <di:identity display='Bob'>sip:1002@pbx.example</di:identity>
    </di:local>
    <di:remote>
      <di:identity display='Alice &amp; Co'>sip:1001@pbx.example</di:identity>
      <di:target uri='sip:1001@10.0.0.5:5060'/>
    </di:remote>
  </di:dialog>
</di:dialog-info>"#;

        let doc = DialogInfoDocument::parse(xml.as_bytes()).expect("parse full RFC 4235 XML");
        assert_eq!(doc.version, 7);
        assert_eq!(doc.state, DialogInfoState::Partial);
        let d = &doc.dialogs[0];
        assert_eq!(d.call_id.as_deref(), Some("cid-987@10.0.0.1"));
        assert_eq!(d.local_tag.as_deref(), Some("ltag-1002"));
        assert_eq!(d.remote_tag.as_deref(), Some("rtag-1001"));
        assert_eq!(d.remote_display.as_deref(), Some("Alice & Co"));
        assert_eq!(d.remote_uri.as_deref(), Some("sip:1001@pbx.example"));
        assert_eq!(d.remote_target.as_deref(), Some("sip:1001@10.0.0.5:5060"));

        let rep = d
            .pickup_replaces()
            .expect("early recipient exposes Replaces");
        assert_eq!(rep.call_id, "cid-987@10.0.0.1");
        assert_eq!(rep.to_tag, "rtag-1001");
        assert_eq!(rep.from_tag, "ltag-1002");
        assert!(rep.early_only);
        assert_eq!(
            rep.to_string(),
            "cid-987@10.0.0.1;to-tag=rtag-1001;from-tag=ltag-1002;early-only"
        );
    }

    #[test]
    fn outbound_early_aggregates_to_busy_without_pickup_and_empty_is_idle() {
        let outbound_early = r#"<dialog-info xmlns="urn:ietf:params:xml:ns:dialog-info" version="1" state="full" entity="sip:1002@pbx">
  <dialog id="1" call-id="c1" local-tag="lt" remote-tag="rt" direction="initiator">
    <state>early</state>
  </dialog>
</dialog-info>"#;
        let doc =
            DialogInfoDocument::parse(outbound_early.as_bytes()).expect("parse outbound early");
        assert_eq!(doc.dialogs[0].pickup_replaces(), None);
        assert_eq!(
            DialogInfoDocument::aggregate_dialogs(&doc.dialogs).0,
            BlfStatus::Busy
        );

        let empty = r#"<dialog-info xmlns="urn:ietf:params:xml:ns:dialog-info" version="2" state="full" entity="sip:1002@pbx"/>"#;
        let doc_empty = DialogInfoDocument::parse(empty.as_bytes()).expect("parse empty root");
        assert!(doc_empty.dialogs.is_empty());
        assert_eq!(
            DialogInfoDocument::aggregate_dialogs(&doc_empty.dialogs).0,
            BlfStatus::Idle
        );

        let oversized = vec![b' '; MAX_DIALOG_INFO_BYTES + 1];
        assert!(DialogInfoDocument::parse(&oversized).is_err());
    }
}
