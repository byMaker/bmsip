//! MODULE_CONTRACT: Zero-dependency RFC 3863 / RFC 4480 PIDF & XPIDF presence payload parser (`PidfDocument`, `PresenceBasicState`, `PresenceActivity`).
//! INVARIANTS: Panic-free bounded parsing (`<= 64 KiB`), namespace-prefix-agnostic XML scanning, zero external crates.
//! RFC_REFS: RFC 3856; RFC 3863; RFC 4480.

use crate::error::SipError;
use crate::sip::dialog_info::{
    find_tag_end, parse_xml_attributes, split_tag_name_and_attrs, strip_xml_ns, unescape_xml,
};

/// SIP `Event` package token for presence notifications (RFC 3856).
pub const PRESENCE_EVENT_PACKAGE: &str = "presence";
/// Primary MIME media type for PIDF XML presence bodies (RFC 3863).
pub const PIDF_CONTENT_TYPE: &str = "application/pidf+xml";
/// Legacy MIME media type for XPIDF XML presence bodies.
pub const XPIDF_CONTENT_TYPE: &str = "application/xpidf+xml";
/// `Accept` header advertised on companion `SUBSCRIBE (Event: presence)` requests.
pub const PRESENCE_ACCEPT_HEADER: &str = "application/pidf+xml, application/xpidf+xml";
/// Maximum accepted PIDF/XPIDF XML body size in bytes (`64 KiB`).
pub const MAX_PIDF_BYTES: usize = 64 * 1024;
/// Maximum stored note length in Unicode scalar values.
const MAX_NOTE_CHARS: usize = 128;

/// Aggregate availability derived from PIDF `<basic>` or XPIDF `<status status="...">` elements.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PresenceBasicState {
    Open,
    Closed,
}

/// Optional rich presence activity derived from RPID (RFC 4480), Asterisk `ep:activities`, or XPIDF substatus.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PresenceActivity {
    Available,
    OnThePhone,
    Busy,
    DoNotDisturb,
    Away,
}

impl PresenceActivity {
    fn priority(self) -> u8 {
        match self {
            Self::DoNotDisturb => 5,
            Self::OnThePhone => 4,
            Self::Busy => 3,
            Self::Away => 2,
            Self::Available => 1,
        }
    }

    fn merge(current: Option<Self>, candidate: Self) -> Option<Self> {
        match current {
            Some(existing) if existing.priority() >= candidate.priority() => Some(existing),
            _ => Some(candidate),
        }
    }
}

/// Parsed RFC 3863 PIDF or legacy XPIDF `<presence>` document.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct PidfDocument {
    pub entity: String,
    pub basic: Option<PresenceBasicState>,
    pub activity: Option<PresenceActivity>,
    pub note: Option<String>,
}

impl PidfDocument {
    /// Parses an `application/pidf+xml` or `application/xpidf+xml` payload into [`PidfDocument`].
    pub fn parse(body: &[u8]) -> Result<Self, SipError> {
        if body.len() > MAX_PIDF_BYTES {
            return Err(SipError::ParseError(format!(
                "PIDF body exceeds {MAX_PIDF_BYTES} byte limit ({} bytes)",
                body.len()
            )));
        }
        let raw = std::str::from_utf8(body)
            .map_err(|e| SipError::ParseError(format!("non-UTF-8 PIDF XML: {e}")))?;
        parse_pidf_xml(raw)
    }

    /// Returns `true` when the document reports Do Not Disturb via RPID activity or note text.
    pub fn is_dnd(&self) -> bool {
        self.activity == Some(PresenceActivity::DoNotDisturb)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum NotePriority {
    None,
    Root,
    TupleOrPerson,
}

fn truncate_note(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let mut out = String::new();
    for (idx, ch) in trimmed.chars().enumerate() {
        if idx >= MAX_NOTE_CHARS {
            break;
        }
        out.push(ch);
    }
    Some(out)
}

fn note_implies_dnd(note: &str) -> bool {
    let lower = note.trim().to_ascii_lowercase();
    matches!(
        lower.as_str(),
        "dnd" | "do not disturb" | "do-not-disturb" | "do_not_disturb"
    )
}

fn parse_activity_tag(local_name: &str) -> Option<PresenceActivity> {
    match local_name {
        "do-not-disturb" | "dnd" => Some(PresenceActivity::DoNotDisturb),
        "on-the-phone" | "onthephone" => Some(PresenceActivity::OnThePhone),
        "busy" => Some(PresenceActivity::Busy),
        "away" => Some(PresenceActivity::Away),
        "available" => Some(PresenceActivity::Available),
        _ => None,
    }
}

fn parse_pidf_xml(raw: &str) -> Result<PidfDocument, SipError> {
    let text = raw.strip_prefix('\u{feff}').unwrap_or(raw);
    let bytes = text.as_bytes();
    let len = bytes.len();
    let mut pos = 0usize;

    let mut found_root = false;
    let mut doc = PidfDocument::default();
    let mut saw_open = false;
    let mut saw_closed = false;

    let mut in_tuple_or_person_depth: usize = 0;
    let mut activities_depth: usize = 0;
    let mut capture_tag: Option<&'static str> = None;
    let mut text_buf = String::new();
    let mut note_priority = NotePriority::None;

    while pos < len {
        if bytes[pos] == b'<' {
            if text[pos..].starts_with("<![CDATA[") {
                let Some(end_rel) = text[pos + 9..].find("]]>") else {
                    return Err(SipError::ParseError(
                        "unterminated CDATA section in PIDF".to_string(),
                    ));
                };
                if capture_tag.is_some() {
                    text_buf.push_str(&text[pos + 9..pos + 9 + end_rel]);
                }
                pos += 9 + end_rel + 3;
                continue;
            }

            if let Some(tag_name) = capture_tag.take() {
                let val = unescape_xml(text_buf.trim());
                match tag_name {
                    "basic" => match val.trim().to_ascii_lowercase().as_str() {
                        "open" => saw_open = true,
                        "closed" => saw_closed = true,
                        _ => {}
                    },
                    "note" => {
                        if let Some(note) = truncate_note(&val) {
                            let cand_prio = if in_tuple_or_person_depth > 0 {
                                NotePriority::TupleOrPerson
                            } else {
                                NotePriority::Root
                            };
                            let should_store = matches!(
                                (note_priority, cand_prio),
                                (NotePriority::None, _)
                                    | (NotePriority::Root, NotePriority::TupleOrPerson)
                            );
                            if should_store {
                                note_priority = cand_prio;
                                doc.note = Some(note.clone());
                            }
                            if note_implies_dnd(&note) {
                                doc.activity = PresenceActivity::merge(
                                    doc.activity,
                                    PresenceActivity::DoNotDisturb,
                                );
                            }
                        }
                    }
                    _ => {}
                }
                text_buf.clear();
            }

            if text[pos..].starts_with("<!--") {
                let Some(end_rel) = text[pos + 4..].find("-->") else {
                    return Err(SipError::ParseError(
                        "unterminated XML comment in PIDF".to_string(),
                    ));
                };
                pos += 4 + end_rel + 3;
                continue;
            }
            if text[pos..].starts_with("<?") {
                let Some(end_rel) = text[pos + 2..].find("?>") else {
                    return Err(SipError::ParseError(
                        "unterminated XML prolog in PIDF".to_string(),
                    ));
                };
                pos += 2 + end_rel + 2;
                continue;
            }

            let Some(close_idx) = find_tag_end(text, pos + 1) else {
                return Err(SipError::ParseError(
                    "unterminated XML tag in PIDF".to_string(),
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
                    "tuple" | "person" => {
                        in_tuple_or_person_depth = in_tuple_or_person_depth.saturating_sub(1);
                    }
                    "activities" => {
                        activities_depth = activities_depth.saturating_sub(1);
                    }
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
                "presence" => {
                    found_root = true;
                    for (k, v) in &attrs {
                        if k == "entity" && !v.trim().is_empty() {
                            doc.entity = v.trim().to_string();
                        }
                    }
                }
                "presentity" if found_root => {
                    if doc.entity.is_empty() {
                        for (k, v) in &attrs {
                            if k == "uri" && !v.trim().is_empty() {
                                doc.entity = v.trim().to_string();
                            }
                        }
                    }
                }
                "tuple" | "person" if found_root && !self_closing => {
                    in_tuple_or_person_depth = in_tuple_or_person_depth.saturating_add(1);
                }
                "activities" if found_root && !self_closing => {
                    activities_depth = activities_depth.saturating_add(1);
                }
                "basic" if found_root && !self_closing => {
                    capture_tag = Some("basic");
                }
                "note" if found_root && !self_closing => {
                    capture_tag = Some("note");
                }
                "status" if found_root => {
                    for (k, v) in &attrs {
                        if k == "status" {
                            match v.trim().to_ascii_lowercase().as_str() {
                                "open" => saw_open = true,
                                "closed" => saw_closed = true,
                                "inuse" | "in-use" => {
                                    saw_open = true;
                                    doc.activity = PresenceActivity::merge(
                                        doc.activity,
                                        PresenceActivity::OnThePhone,
                                    );
                                }
                                _ => {}
                            }
                        }
                    }
                }
                "msnsubstatus" if found_root => {
                    for (k, v) in &attrs {
                        if k == "substatus" {
                            match v.trim().to_ascii_lowercase().as_str() {
                                "onthephone" | "on-the-phone" => {
                                    doc.activity = PresenceActivity::merge(
                                        doc.activity,
                                        PresenceActivity::OnThePhone,
                                    );
                                }
                                "busy" => {
                                    doc.activity = PresenceActivity::merge(
                                        doc.activity,
                                        PresenceActivity::Busy,
                                    );
                                }
                                "away" => {
                                    doc.activity = PresenceActivity::merge(
                                        doc.activity,
                                        PresenceActivity::Away,
                                    );
                                }
                                "dnd" | "do-not-disturb" => {
                                    doc.activity = PresenceActivity::merge(
                                        doc.activity,
                                        PresenceActivity::DoNotDisturb,
                                    );
                                }
                                _ => {}
                            }
                        }
                    }
                }
                other if found_root && activities_depth > 0 => {
                    if let Some(act) = parse_activity_tag(other) {
                        doc.activity = PresenceActivity::merge(doc.activity, act);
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
            "missing <presence> root element".to_string(),
        ));
    }

    // RFC 3863 §4.1.2: open takes precedence when aggregating multiple tuples.
    doc.basic = if saw_open {
        Some(PresenceBasicState::Open)
    } else if saw_closed {
        Some(PresenceBasicState::Closed)
    } else {
        None
    };

    Ok(doc)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_asterisk_registered_unregistered_and_inuse_pidf() {
        let idle = r#"<?xml version="1.0" encoding="UTF-8"?>
<presence entity="sip:1002@172.20.0.10" xmlns="urn:ietf:params:xml:ns:pidf" xmlns:dm="urn:ietf:params:xml:ns:pidf:data-model" xmlns:rpid="urn:ietf:params:xml:ns:pidf:rpid">
  <tuple id="1002">
    <status><basic>open</basic></status>
    <contact priority="1">sip:1002@172.20.0.10</contact>
  </tuple>
  <dm:person><dm:note>Ready</dm:note></dm:person>
</presence>"#;
        let doc = PidfDocument::parse(idle.as_bytes()).expect("idle pidf");
        assert_eq!(doc.entity, "sip:1002@172.20.0.10");
        assert_eq!(doc.basic, Some(PresenceBasicState::Open));
        assert_eq!(doc.activity, None);
        assert_eq!(doc.note.as_deref(), Some("Ready"));
        assert!(!doc.is_dnd());

        let unreg = r#"<?xml version="1.0" encoding="UTF-8"?>
<presence entity="sip:1004@172.20.0.10" xmlns="urn:ietf:params:xml:ns:pidf">
  <tuple id="1004">
    <status><basic>closed</basic></status>
  </tuple>
</presence>"#;
        let doc = PidfDocument::parse(unreg.as_bytes()).expect("closed pidf");
        assert_eq!(doc.basic, Some(PresenceBasicState::Closed));
        assert_eq!(doc.activity, None);

        let inuse = r#"<?xml version="1.0" encoding="UTF-8"?>
<presence entity="sip:1002@172.20.0.10" xmlns="urn:ietf:params:xml:ns:pidf" xmlns:ep="urn:ietf:params:xml:ns:pidf:status:rpid-status">
  <note>On the phone</note>
  <tuple id="1002">
    <status>
      <basic>open</basic>
      <ep:activities><ep:busy/></ep:activities>
    </status>
    <note>On the phone (line 1)</note>
  </tuple>
</presence>"#;
        let doc = PidfDocument::parse(inuse.as_bytes()).expect("inuse pidf");
        assert_eq!(doc.basic, Some(PresenceBasicState::Open));
        assert_eq!(doc.activity, Some(PresenceActivity::Busy));
        assert_eq!(doc.note.as_deref(), Some("On the phone (line 1)"));
        assert!(!doc.is_dnd());
    }

    #[test]
    fn parses_dnd_via_rpid_activity_and_via_note() {
        let rpid_dnd = r#"<presence entity="sip:1002@pbx.local">
  <tuple id="t1"><status><basic>open</basic></status></tuple>
  <dm:person>
    <rpid:activities>
      <rpid:on-the-phone/>
      <rpid:do-not-disturb/>
    </rpid:activities>
    <dm:note>Focus time</dm:note>
  </dm:person>
</presence>"#;
        let doc = PidfDocument::parse(rpid_dnd.as_bytes()).expect("rpid dnd");
        assert_eq!(doc.basic, Some(PresenceBasicState::Open));
        assert_eq!(doc.activity, Some(PresenceActivity::DoNotDisturb));
        assert!(doc.is_dnd());
        assert_eq!(doc.note.as_deref(), Some("Focus time"));

        let note_dnd = r#"<presence entity="sip:1002@pbx.local">
  <tuple id="t1"><status><basic>open</basic></status><note>Do Not Disturb</note></tuple>
</presence>"#;
        let doc = PidfDocument::parse(note_dnd.as_bytes()).expect("note dnd");
        assert!(doc.is_dnd());
        assert_eq!(doc.note.as_deref(), Some("Do Not Disturb"));
    }

    #[test]
    fn parses_freeswitch_and_multi_tuple_pidf() {
        let fs_unreg = r#"<?xml version="1.0"?>
<presence xmlns="urn:ietf:params:xml:ns:pidf" xmlns:dm="urn:ietf:params:xml:ns:pidf:data-model" entity="sip:710@freeswitch">
  <tuple id="t1">
    <status><basic>closed</basic></status>
  </tuple>
  <dm:person id="p1">
    <dm:note>Unregistered</dm:note>
  </dm:person>
</presence>"#;
        let doc = PidfDocument::parse(fs_unreg.as_bytes()).expect("fs unreg");
        assert_eq!(doc.basic, Some(PresenceBasicState::Closed));
        assert_eq!(doc.note.as_deref(), Some("Unregistered"));

        let multi = r#"<presence entity="sip:1002@pbx.local">
  <tuple id="a"><status><basic>closed</basic></status></tuple>
  <tuple id="b"><status><basic>open</basic></status></tuple>
</presence>"#;
        let doc = PidfDocument::parse(multi.as_bytes()).expect("multi tuple");
        assert_eq!(doc.basic, Some(PresenceBasicState::Open));
    }

    #[test]
    fn parses_legacy_xpidf_open_closed_and_inuse() {
        let x_open = r#"<?xml version="1.0"?>
<!DOCTYPE presence PUBLIC "-//IETF//DTD RFCxxxx XPIDF 1.0//EN" "xpidf.dtd">
<presence>
  <presentity uri="sip:1002@pbx.local;method=SUBSCRIBE" />
  <atom id="1002">
    <address uri="sip:1002@pbx.local;user=ip" priority="0.800000">
      <status status="open" />
      <msnsubstatus substatus="online" />
    </address>
  </atom>
</presence>"#;
        let doc = PidfDocument::parse(x_open.as_bytes()).expect("xpidf open");
        assert_eq!(doc.entity, "sip:1002@pbx.local;method=SUBSCRIBE");
        assert_eq!(doc.basic, Some(PresenceBasicState::Open));
        assert_eq!(doc.activity, None);

        let x_closed = r#"<presence><presentity uri="sip:1002@pbx.local"/><atom id="1"><address uri="sip:1002@pbx.local"><status status="closed"/></address></atom></presence>"#;
        let doc = PidfDocument::parse(x_closed.as_bytes()).expect("xpidf closed");
        assert_eq!(doc.basic, Some(PresenceBasicState::Closed));

        let x_inuse = r#"<presence><presentity uri="sip:1002@pbx.local"/><atom id="1"><address uri="sip:1002@pbx.local"><status status="inuse"/><msnsubstatus substatus="onthephone"/></address></atom></presence>"#;
        let doc = PidfDocument::parse(x_inuse.as_bytes()).expect("xpidf inuse");
        assert_eq!(doc.basic, Some(PresenceBasicState::Open));
        assert_eq!(doc.activity, Some(PresenceActivity::OnThePhone));
    }

    #[test]
    fn rejects_malformed_and_oversized_pidf() {
        assert!(PidfDocument::parse(b"<dialog-info version=\"1\"/>").is_err());
        assert!(PidfDocument::parse(b"<presence><tuple>").is_ok());
        assert!(PidfDocument::parse(b"<presence").is_err());
        let huge = vec![b' '; MAX_PIDF_BYTES + 1];
        assert!(PidfDocument::parse(&huge).is_err());
    }
}
