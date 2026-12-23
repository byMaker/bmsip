#![forbid(unsafe_code)]

//! MODULE_CONTRACT: Linux CLI SIP endpoint (`bmsip-cli`) built on `bmsip-engine` supporting `call`, `listen`, `mwi`, `message`, `analyze`, `selftest`, and `interop`.
//! INVARIANTS: `#![forbid(unsafe_code)]`; uses only `bmsip-engine` public API; zero `.unwrap()`/`.expect()` outside tests; POSIX/GNU exit codes (`0` success, `1` runtime/test failure, `2` CLI usage error, `130` interrupted by `SIGINT`/`SIGTERM`).
//! RFC_REFS: RFC 3261, RFC 3428, RFC 3550, RFC 3842, RFC 4733, RFC 6665.

mod analyzer;
mod live_audio;

use std::net::{IpAddr, Ipv4Addr, SocketAddr, ToSocketAddrs};
use std::process::ExitCode;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use bmsip_engine::bmsip_core::dialog::{
    MessageDeliveryStatus, MwiMode, RegistrationState, UaConfig,
};
use bmsip_engine::bmsip_core::sdp::{RtpCodec, SrtpMode};
use bmsip_engine::bmsip_core::sip::{SipTransport, SipUri};
use bmsip_engine::bmsip_media::{DtmfDigit, WavPcm16};
use bmsip_engine::{
    AudioPort, EngineCommand, EngineConfig, EngineEvent, NullAudioPort, SipEngine, TlsConfig,
    WavAudioHandle, WavAudioPort,
};
use live_audio::{LiveAudioHandle, LiveLinuxAudioPort};

static INTERRUPTED: AtomicBool = AtomicBool::new(false);

fn is_interrupted() -> bool {
    INTERRUPTED.load(Ordering::SeqCst)
}

#[derive(Debug, PartialEq, Eq)]
enum CliError {
    Usage {
        subcommand: Option<&'static str>,
        message: String,
    },
    Runtime(String),
    Interrupted,
}

impl CliError {
    fn usage(subcommand: Option<&'static str>, message: impl Into<String>) -> Self {
        Self::Usage {
            subcommand,
            message: message.into(),
        }
    }

    fn runtime(message: impl Into<String>) -> Self {
        Self::Runtime(message.into())
    }
}

#[derive(Debug, PartialEq)]
enum ParseOutcome<T> {
    Help(&'static str),
    Run(T),
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct Verbosity {
    quiet: bool,
    verbose: bool,
}

impl Verbosity {
    fn set_quiet(&mut self) {
        self.quiet = true;
        self.verbose = false;
    }

    fn set_verbose(&mut self) {
        self.verbose = true;
        self.quiet = false;
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct VoicemailSummary {
    messages_waiting: bool,
    message_account: Option<String>,
    new_messages: u32,
    old_messages: u32,
    urgent_new: u32,
    urgent_old: u32,
}

fn parse_transport_arg(raw: &str) -> Result<SipTransport, String> {
    match raw.to_ascii_lowercase().as_str() {
        "udp" => Ok(SipTransport::Udp),
        "tcp" => Ok(SipTransport::Tcp),
        "tls" => Ok(SipTransport::Tls),
        _ => Err(format!(
            "unsupported --transport '{raw}' (expected udp, tcp, or tls)"
        )),
    }
}

fn parse_mwi_mode_arg(raw: &str, allow_off: bool) -> Result<MwiMode, String> {
    match raw.to_ascii_lowercase().as_str() {
        "off" | "disabled" if allow_off => Ok(MwiMode::Disabled),
        "unsolicited" | "unsolicited-only" => Ok(MwiMode::UnsolicitedOnly),
        "solicited" => Ok(MwiMode::Solicited),
        "auto" => Ok(MwiMode::Auto),
        _ if allow_off => Err(format!(
            "unsupported --mwi '{raw}' (expected off, unsolicited, solicited, or auto)"
        )),
        _ => Err(format!(
            "unsupported --mode '{raw}' (expected auto, solicited, or unsolicited)"
        )),
    }
}

fn build_tls_config(
    tls_ca: Option<&str>,
    tls_server_name: Option<&str>,
    tls_insecure: bool,
) -> Result<TlsConfig, CliError> {
    let ca_cert_pem = match tls_ca {
        Some(path) => Some(
            std::fs::read_to_string(path)
                .map_err(|e| CliError::runtime(format!("failed to read --tls-ca '{path}': {e}")))?,
        ),
        None => None,
    };
    Ok(TlsConfig {
        ca_cert_pem,
        server_name: tls_server_name.map(str::to_string),
        accept_invalid_certs: tls_insecure,
        ..TlsConfig::default()
    })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DtmfMode {
    Rfc4733,
    Info,
}

impl DtmfMode {
    fn parse(raw: &str) -> Result<Self, String> {
        match raw.to_ascii_lowercase().as_str() {
            "rfc4733" => Ok(Self::Rfc4733),
            "info" => Ok(Self::Info),
            _ => Err(format!(
                "unsupported --dtmf-mode '{raw}' (expected rfc4733 or info)"
            )),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CodecChoice {
    Opus,
    G722,
    Pcmu,
    Pcma,
}

impl CodecChoice {
    fn parse(raw: &str) -> Result<Self, String> {
        match raw.to_ascii_lowercase().as_str() {
            "opus" => Ok(Self::Opus),
            "g722" => Ok(Self::G722),
            "pcmu" => Ok(Self::Pcmu),
            "pcma" => Ok(Self::Pcma),
            _ => Err(format!(
                "unsupported --codec '{raw}' (expected opus, g722, pcmu, or pcma)"
            )),
        }
    }

    fn default_wav_sample_rate_hz(self) -> u32 {
        match self {
            Self::Opus => 48_000,
            Self::G722 => 16_000,
            Self::Pcmu | Self::Pcma => 8_000,
        }
    }

    fn supported_codecs(self) -> Vec<RtpCodec> {
        match self {
            Self::Opus => vec![
                RtpCodec::opus(),
                RtpCodec::g722(),
                RtpCodec::pcmu(),
                RtpCodec::pcma(),
                RtpCodec::cn(),
                RtpCodec::telephone_event_48k(102),
                RtpCodec::telephone_event(101),
            ],
            Self::G722 => vec![
                RtpCodec::g722(),
                RtpCodec::pcmu(),
                RtpCodec::pcma(),
                RtpCodec::cn(),
                RtpCodec::telephone_event(101),
            ],
            Self::Pcmu => vec![
                RtpCodec::pcmu(),
                RtpCodec::pcma(),
                RtpCodec::cn(),
                RtpCodec::telephone_event(101),
            ],
            Self::Pcma => vec![
                RtpCodec::pcma(),
                RtpCodec::pcmu(),
                RtpCodec::cn(),
                RtpCodec::telephone_event(101),
            ],
        }
    }
}

#[derive(Debug, PartialEq)]
struct CallCliArgs {
    server: String,
    user: String,
    password: String,
    target: String,
    transport: SipTransport,
    srtp_mode: SrtpMode,
    tls_ca: Option<String>,
    tls_server_name: Option<String>,
    tls_insecure: bool,
    duration_ms: u64,
    tone_hz: u32,
    codec: CodecChoice,
    mic_gain: f32,
    live_audio: bool,
    dtmf: Option<String>,
    dtmf_mode: DtmfMode,
    hold_ms: Option<u64>,
    transfer: Option<String>,
    wav_in: Option<String>,
    wav_out: Option<String>,
    json_report: Option<String>,
    verbosity: Verbosity,
}

#[derive(Debug, PartialEq)]
struct ListenCliArgs {
    server: String,
    user: String,
    password: String,
    transport: SipTransport,
    srtp_mode: SrtpMode,
    tls_ca: Option<String>,
    tls_server_name: Option<String>,
    tls_insecure: bool,
    duration_ms: u64,
    codec: CodecChoice,
    mic_gain: f32,
    live_audio: bool,
    mwi_mode: MwiMode,
    wav_out: Option<String>,
    json_report: Option<String>,
    verbosity: Verbosity,
}

#[derive(Debug, PartialEq, Eq)]
struct MwiCliArgs {
    server: String,
    user: String,
    password: String,
    transport: SipTransport,
    tls_ca: Option<String>,
    tls_server_name: Option<String>,
    tls_insecure: bool,
    mwi_mode: MwiMode,
    mwi_target: Option<String>,
    wait_ms: u64,
    watch: bool,
    json: bool,
    verbosity: Verbosity,
}

#[derive(Debug, PartialEq, Eq)]
struct AnalyzeCliArgs {
    wav_path: String,
    tone_hz: Option<u32>,
    verbosity: Verbosity,
}

#[derive(Debug, PartialEq, Eq)]
struct SelftestCliArgs {
    server: String,
    user: String,
    password: String,
    duration_ms: u64,
    verbosity: Verbosity,
}

#[derive(Debug, PartialEq, Eq)]
struct InteropCliArgs {
    asterisk: String,
    freeswitch: String,
    kamailio: String,
    duration_ms: u64,
    verbosity: Verbosity,
}

#[derive(Debug, PartialEq, Eq)]
struct MessageCliArgs {
    server: String,
    domain: Option<String>,
    user: String,
    password: String,
    target: String,
    text: String,
    transport: SipTransport,
    tls_ca: Option<String>,
    tls_server_name: Option<String>,
    tls_insecure: bool,
    wait_reply_secs: u64,
    verbosity: Verbosity,
}

#[derive(Debug, PartialEq)]
enum CliCommand {
    Call(CallCliArgs),
    Listen(ListenCliArgs),
    Mwi(MwiCliArgs),
    Message(MessageCliArgs),
    Analyze(AnalyzeCliArgs),
    Selftest(SelftestCliArgs),
    Interop(InteropCliArgs),
}

#[derive(Debug, PartialEq)]
enum CliInvocation {
    Print(&'static str),
    Version,
    Run(Box<CliCommand>),
}

enum AudioInspector {
    Wav(WavAudioHandle),
    Live(LiveAudioHandle),
}

impl AudioInspector {
    fn recorded_wav(&self) -> WavPcm16 {
        match self {
            Self::Wav(h) => h.recorded_wav(),
            Self::Live(h) => h.recorded_wav(),
        }
    }
}

const USAGE_TOP: &str = concat!(
    "bmsip-cli v",
    env!("CARGO_PKG_VERSION"),
    "\n\n",
    "USAGE:\n",
    "  bmsip-cli [GLOBAL OPTIONS] <COMMAND> [OPTIONS]\n",
    "  bmsip-cli help [COMMAND]\n\n",
    "COMMANDS:\n",
    "  call       Place an outbound SIP call (WAV tone/clip or live audio)\n",
    "  listen     Register and auto-answer an incoming SIP call\n",
    "  mwi        Inspect or watch voicemail MWI counts (RFC 3842 / RFC 6665)\n",
    "  message    Send an out-of-dialog SIP MESSAGE (RFC 3428) and wait for status\n",
    "  analyze    Run standalone DSP audio quality inspection on a mono WAV file\n",
    "  selftest   Run 7 echo audio benchmarks against a SIP server\n",
    "  interop    Run 12-scenario suite across Asterisk, FreeSWITCH, and Kamailio\n\n",
    "GLOBAL OPTIONS:\n",
    "  -h, --help       Print help (pass after a command for command-specific help)\n",
    "  -V, --version    Print version information\n",
    "  -v, --verbose    Log SIP/RTP/MWI engine events to stderr\n",
    "  -q, --quiet      Suppress informational progress output on stdout\n\n",
    "ENVIRONMENT:\n",
    "  BMSIP_PASSWORD   Default SIP password when -p/--password is omitted\n\n",
    "EXIT CODES:\n",
    "  0    Success\n",
    "  1    SIP/RTP/test runtime failure\n",
    "  2    CLI usage / syntax error\n",
    "  130  Interrupted by SIGINT/SIGTERM (after sending BYE and UNREGISTER)\n\n",
    "Run 'bmsip-cli <COMMAND> --help' for command options. GNU '--flag=value' syntax is supported."
);

const USAGE_CALL: &str = concat!(
    "bmsip-cli call — Place an outbound SIP call\n\n",
    "USAGE:\n",
    "  bmsip-cli call -s <host:port> -u <user> [-p <pass>] -t <sip_or_tel_uri> [OPTIONS]\n\n",
    "REQUIRED:\n",
    "  -s, --server <host:port>      SIP registrar host[:port]\n",
    "  -u, --user <user>             SIP username\n",
    "  -p, --password <pass>         SIP password (or set BMSIP_PASSWORD)\n",
    "  -t, --target <uri>            Target sip:, sips:, or tel: URI\n\n",
    "OPTIONS:\n",
    "      --transport <proto>       SIP transport: udp (default), tcp, or tls\n",
    "      --srtp <mode>             SRTP encryption: off (default), optional, or sdes\n",
    "      --tls-ca <path>           PEM CA bundle for TLS server verification\n",
    "      --tls-server-name <host>  Explicit TLS SNI / certificate hostname\n",
    "      --tls-insecure            Disable TLS certificate verification (lab only)\n",
    "  -d, --duration-ms <ms>        Active call duration in ms (default: 1000)\n",
    "      --tone-hz <hz>            Generated / expected sine tone Hz (default: 440)\n",
    "  -c, --codec <name>            Preferred codec: opus (default), g722, pcmu, pcma\n",
    "      --mic-gain <mult>         Live mic gain multiplier (default: 4.0)\n",
    "      --live-audio              Use 48 kHz live PipeWire/PulseAudio/ALSA audio\n",
    "      --dtmf <digits>           DTMF digits to transmit after answer\n",
    "      --dtmf-mode <mode>        DTMF transport: rfc4733 (default) or info\n",
    "      --hold-ms <ms>            Mid-call hold duration before automatic resume\n",
    "      --transfer <sip_uri>      Blind REFER transfer target before hangup\n",
    "      --wav-in <path>           Input 16-bit mono WAV file to transmit\n",
    "      --wav-out <path>          Write received RX playout audio to WAV\n",
    "      --json-report <path>      Write per-call Black-Box telemetry JSON\n",
    "  -v, --verbose                 Log engine events to stderr\n",
    "  -q, --quiet                   Suppress informational stdout messages\n",
    "  -h, --help                    Print this help message"
);

const USAGE_LISTEN: &str = concat!(
    "bmsip-cli listen — Register and auto-answer an incoming SIP call\n\n",
    "USAGE:\n",
    "  bmsip-cli listen -s <host:port> -u <user> [-p <pass>] [OPTIONS]\n\n",
    "REQUIRED:\n",
    "  -s, --server <host:port>      SIP registrar host[:port]\n",
    "  -u, --user <user>             SIP username\n",
    "  -p, --password <pass>         SIP password (or set BMSIP_PASSWORD)\n\n",
    "OPTIONS:\n",
    "      --transport <proto>       SIP transport: udp (default), tcp, or tls\n",
    "      --srtp <mode>             SRTP encryption: off (default), optional, or sdes\n",
    "      --tls-ca <path>           PEM CA bundle for TLS server verification\n",
    "      --tls-server-name <host>  Explicit TLS SNI / certificate hostname\n",
    "      --tls-insecure            Disable TLS certificate verification (lab only)\n",
    "  -d, --duration-ms <ms>        Answered call duration in ms (default: 10000)\n",
    "  -c, --codec <name>            Preferred codec: opus (default), g722, pcmu, pcma\n",
    "      --mic-gain <mult>         Live mic gain multiplier (default: 4.0)\n",
    "      --live-audio              Use 48 kHz live PipeWire/PulseAudio/ALSA audio\n",
    "      --mwi <mode>              MWI handling: unsolicited (default), auto, solicited, off\n",
    "      --wav-out <path>          Write received RX playout audio to WAV\n",
    "      --json-report <path>      Write per-call Black-Box telemetry JSON\n",
    "  -v, --verbose                 Log engine events to stderr\n",
    "  -q, --quiet                   Suppress informational stdout messages\n",
    "  -h, --help                    Print this help message"
);

const USAGE_MWI: &str = concat!(
    "bmsip-cli mwi — Check or watch Voicemail MWI counts (RFC 3842 / RFC 6665)\n\n",
    "USAGE:\n",
    "  bmsip-cli mwi -s <host:port> -u <user> [-p <pass>] [OPTIONS]\n\n",
    "REQUIRED:\n",
    "  -s, --server <host:port>      SIP registrar host[:port]\n",
    "  -u, --user <user>             SIP username\n",
    "  -p, --password <pass>         SIP password (or set BMSIP_PASSWORD)\n\n",
    "OPTIONS:\n",
    "      --transport <proto>       SIP transport: udp (default), tcp, or tls\n",
    "      --tls-ca <path>           PEM CA bundle for TLS server verification\n",
    "      --tls-server-name <host>  Explicit TLS SNI / certificate hostname\n",
    "      --tls-insecure            Disable TLS certificate verification (lab only)\n",
    "      --mode <mode>             MWI mode: auto (default), solicited, or unsolicited\n",
    "      --mwi-target <sip_uri>    Override SUBSCRIBE Request-URI (defaults to account AOR)\n",
    "      --wait-ms <ms>            Wait timeout in ms (default: 3000; 0 in --watch waits until Ctrl+C)\n",
    "      --watch                   Keep watching MWI NOTIFY updates until timeout or Ctrl+C\n",
    "      --json                    Print MWI updates as JSON lines on stdout\n",
    "  -v, --verbose                 Log engine events to stderr\n",
    "  -q, --quiet                   Suppress status messages when no update arrives\n",
    "  -h, --help                    Print this help message"
);

const USAGE_MESSAGE: &str = concat!(
    "bmsip-cli message — Send an out-of-dialog SIP MESSAGE (RFC 3428)\n\n",
    "USAGE:\n",
    "  bmsip-cli message -s <host:port> -u <user> [-p <pass>] --target <sip_uri> --text <msg> [OPTIONS]\n\n",
    "REQUIRED:\n",
    "  -s, --server <host:port>      SIP registrar host[:port] (alias: --registrar)\n",
    "  -u, --user <user>             SIP username (alias: --username)\n",
    "  -p, --password <pass>         SIP password (or set BMSIP_PASSWORD)\n",
    "      --target <sip_uri>        Destination SIP URI or extension\n",
    "      --text <msg>              UTF-8 text body (text/plain; charset=UTF-8)\n\n",
    "OPTIONS:\n",
    "      --domain <domain>         Override SIP domain (defaults to server host)\n",
    "      --transport <proto>       SIP transport: udp (default), tcp, or tls\n",
    "      --tls-ca <path>           PEM CA bundle for TLS server verification\n",
    "      --tls-server-name <host>  Explicit TLS SNI / certificate hostname\n",
    "      --tls-insecure            Disable TLS certificate verification (lab only)\n",
    "      --wait-reply-secs <sec>   Wait N seconds for incoming reply MESSAGE (default: 0)\n",
    "  -v, --verbose                 Log engine events to stderr\n",
    "  -q, --quiet                   Suppress informational stdout messages\n",
    "  -h, --help                    Print this help message"
);

const USAGE_ANALYZE: &str = concat!(
    "bmsip-cli analyze — Standalone mono 16-bit WAV DSP quality inspector\n\n",
    "USAGE:\n",
    "  bmsip-cli analyze --wav <path> [--tone-hz <hz>] [OPTIONS]\n\n",
    "REQUIRED:\n",
    "      --wav <path>              Input 16-bit mono WAV file path\n\n",
    "OPTIONS:\n",
    "      --tone-hz <hz>            Expected reference sine tone Hz for SNR analysis\n",
    "  -v, --verbose                 Enable diagnostic logging on stderr\n",
    "  -q, --quiet                   Suppress extra output\n",
    "  -h, --help                    Print this help message"
);

const USAGE_SELFTEST: &str = concat!(
    "bmsip-cli selftest — Single-PBX 7-scenario Echo audio benchmark\n\n",
    "USAGE:\n",
    "  bmsip-cli selftest -s <host:port> -u <user> [-p <pass>] [OPTIONS]\n\n",
    "REQUIRED:\n",
    "  -s, --server <host:port>      SIP PBX host[:port] (extension 601 Echo())\n",
    "  -u, --user <user>             SIP username\n",
    "  -p, --password <pass>         SIP password (or set BMSIP_PASSWORD)\n\n",
    "OPTIONS:\n",
    "  -d, --duration-ms <ms>        Call duration per case in ms (default: 800)\n",
    "  -v, --verbose                 Log engine events to stderr during each case\n",
    "  -q, --quiet                   Keep table output concise\n",
    "  -h, --help                    Print this help message"
);

const USAGE_INTEROP: &str = concat!(
    "bmsip-cli interop — Unified 12-scenario Asterisk + FreeSWITCH + Kamailio benchmark\n\n",
    "USAGE:\n",
    "  bmsip-cli interop [OPTIONS]\n\n",
    "OPTIONS:\n",
    "      --asterisk <host:port>    Asterisk PJSIP address (default: asterisk:5060)\n",
    "      --freeswitch <host:port>  FreeSWITCH Sofia-SIP address (default: freeswitch:5060)\n",
    "      --kamailio <host:port>    Kamailio SIP proxy address (default: kamailio:5060)\n",
    "  -d, --duration-ms <ms>        Call duration per scenario in ms (default: 500)\n",
    "  -v, --verbose                 Log engine events to stderr during scenarios\n",
    "  -q, --quiet                   Keep table output concise\n",
    "  -h, --help                    Print this help message"
);

fn usage_for_subcommand(subcommand: &str) -> Option<&'static str> {
    match subcommand {
        "call" => Some(USAGE_CALL),
        "listen" => Some(USAGE_LISTEN),
        "mwi" => Some(USAGE_MWI),
        "message" => Some(USAGE_MESSAGE),
        "analyze" => Some(USAGE_ANALYZE),
        "selftest" => Some(USAGE_SELFTEST),
        "interop" => Some(USAGE_INTEROP),
        _ => None,
    }
}

fn expand_gnu_args(raw: &[String]) -> Vec<String> {
    let mut out = Vec::with_capacity(raw.len());
    let mut after_double_dash = false;
    for arg in raw {
        if after_double_dash {
            out.push(arg.clone());
            continue;
        }
        if arg == "--" {
            after_double_dash = true;
            continue;
        }
        if arg.starts_with("--") {
            if let Some((flag, val)) = arg.split_once('=') {
                out.push(flag.to_string());
                out.push(val.to_string());
                continue;
            }
        } else if arg.starts_with('-') && arg.len() > 2 {
            let tail = &arg[1..];
            if let Some(first) = tail.chars().next() {
                if matches!(first, 's' | 'u' | 'p' | 't' | 'c' | 'd') {
                    out.push(format!("-{first}"));
                    out.push(tail[first.len_utf8()..].to_string());
                    continue;
                }
                if tail.chars().all(|ch| matches!(ch, 'h' | 'V' | 'v' | 'q')) {
                    for ch in tail.chars() {
                        out.push(format!("-{ch}"));
                    }
                    continue;
                }
            }
        }
        out.push(arg.clone());
    }
    out
}

fn next_arg_value(
    args: &[String],
    idx: &mut usize,
    name: &str,
    subcommand: &'static str,
) -> Result<String, CliError> {
    *idx += 1;
    args.get(*idx)
        .cloned()
        .ok_or_else(|| CliError::usage(Some(subcommand), format!("missing value for {name}")))
}

fn parse_mic_gain(raw: &str) -> Result<f32, String> {
    let val = raw
        .parse::<f32>()
        .map_err(|_| format!("invalid --mic-gain '{raw}'"))?;
    if !val.is_finite() || val <= 0.0 {
        return Err(format!("--mic-gain must be > 0, got '{raw}'"));
    }
    Ok(val)
}

fn resolve_password(
    explicit: Option<String>,
    env_password: Option<&str>,
    subcommand: &'static str,
) -> Result<String, CliError> {
    explicit
        .or_else(|| env_password.filter(|s| !s.is_empty()).map(str::to_string))
        .ok_or_else(|| {
            CliError::usage(
                Some(subcommand),
                "missing --password (or set BMSIP_PASSWORD)",
            )
        })
}

fn parse_call_args(
    args: &[String],
    initial_verbosity: Verbosity,
    env_password: Option<&str>,
) -> Result<ParseOutcome<CallCliArgs>, CliError> {
    let mut server: Option<String> = None;
    let mut user: Option<String> = None;
    let mut password: Option<String> = None;
    let mut target: Option<String> = None;
    let mut transport = SipTransport::Udp;
    let mut srtp_mode = SrtpMode::Disabled;
    let mut tls_ca: Option<String> = None;
    let mut tls_server_name: Option<String> = None;
    let mut tls_insecure = false;
    let mut duration_ms: u64 = 1000;
    let mut tone_hz: u32 = 440;
    let mut codec = CodecChoice::Opus;
    let mut mic_gain: f32 = 4.0;
    let mut live_audio = false;
    let mut dtmf: Option<String> = None;
    let mut dtmf_mode = DtmfMode::Rfc4733;
    let mut hold_ms: Option<u64> = None;
    let mut transfer: Option<String> = None;
    let mut wav_in: Option<String> = None;
    let mut wav_out: Option<String> = None;
    let mut json_report: Option<String> = None;
    let mut verbosity = initial_verbosity;

    let mut i = 0;
    while i < args.len() {
        let flag = args[i].as_str();
        match flag {
            "-h" | "--help" => return Ok(ParseOutcome::Help(USAGE_CALL)),
            "-q" | "--quiet" => verbosity.set_quiet(),
            "-v" | "--verbose" => verbosity.set_verbose(),
            "-s" | "--server" => server = Some(next_arg_value(args, &mut i, "--server", "call")?),
            "-u" | "--user" => user = Some(next_arg_value(args, &mut i, "--user", "call")?),
            "-p" | "--password" => {
                password = Some(next_arg_value(args, &mut i, "--password", "call")?)
            }
            "-t" | "--target" => target = Some(next_arg_value(args, &mut i, "--target", "call")?),
            "--transport" => {
                let val = next_arg_value(args, &mut i, "--transport", "call")?;
                transport =
                    parse_transport_arg(&val).map_err(|e| CliError::usage(Some("call"), e))?;
            }
            "--srtp" => {
                let val = next_arg_value(args, &mut i, "--srtp", "call")?;
                srtp_mode = SrtpMode::parse(&val)
                    .map_err(|e| CliError::usage(Some("call"), e.to_string()))?;
            }
            "--tls-ca" => tls_ca = Some(next_arg_value(args, &mut i, "--tls-ca", "call")?),
            "--tls-server-name" => {
                tls_server_name = Some(next_arg_value(args, &mut i, "--tls-server-name", "call")?)
            }
            "--tls-insecure" => tls_insecure = true,
            "-d" | "--duration-ms" => {
                let raw = next_arg_value(args, &mut i, "--duration-ms", "call")?;
                duration_ms = raw.parse::<u64>().map_err(|_| {
                    CliError::usage(Some("call"), format!("invalid --duration-ms '{raw}'"))
                })?;
            }
            "--tone-hz" => {
                let raw = next_arg_value(args, &mut i, "--tone-hz", "call")?;
                tone_hz = raw.parse::<u32>().map_err(|_| {
                    CliError::usage(Some("call"), format!("invalid --tone-hz '{raw}'"))
                })?;
            }
            "-c" | "--codec" => {
                let val = next_arg_value(args, &mut i, "--codec", "call")?;
                codec = CodecChoice::parse(&val).map_err(|e| CliError::usage(Some("call"), e))?;
            }
            "--mic-gain" => {
                let val = next_arg_value(args, &mut i, "--mic-gain", "call")?;
                mic_gain = parse_mic_gain(&val).map_err(|e| CliError::usage(Some("call"), e))?;
            }
            "--live-audio" => live_audio = true,
            "--dtmf" => dtmf = Some(next_arg_value(args, &mut i, "--dtmf", "call")?),
            "--dtmf-mode" => {
                let val = next_arg_value(args, &mut i, "--dtmf-mode", "call")?;
                dtmf_mode = DtmfMode::parse(&val).map_err(|e| CliError::usage(Some("call"), e))?;
            }
            "--hold-ms" => {
                let raw = next_arg_value(args, &mut i, "--hold-ms", "call")?;
                hold_ms = Some(raw.parse::<u64>().map_err(|_| {
                    CliError::usage(Some("call"), format!("invalid --hold-ms '{raw}'"))
                })?);
            }
            "--transfer" => transfer = Some(next_arg_value(args, &mut i, "--transfer", "call")?),
            "--wav-in" => wav_in = Some(next_arg_value(args, &mut i, "--wav-in", "call")?),
            "--wav-out" => wav_out = Some(next_arg_value(args, &mut i, "--wav-out", "call")?),
            "--json-report" => {
                json_report = Some(next_arg_value(args, &mut i, "--json-report", "call")?)
            }
            other => {
                return Err(CliError::usage(
                    Some("call"),
                    format!("unknown argument '{other}'"),
                ));
            }
        }
        i += 1;
    }

    Ok(ParseOutcome::Run(CallCliArgs {
        server: server.ok_or_else(|| CliError::usage(Some("call"), "missing --server"))?,
        user: user.ok_or_else(|| CliError::usage(Some("call"), "missing --user"))?,
        password: resolve_password(password, env_password, "call")?,
        target: target.ok_or_else(|| CliError::usage(Some("call"), "missing --target"))?,
        transport,
        srtp_mode,
        tls_ca,
        tls_server_name,
        tls_insecure,
        duration_ms,
        tone_hz,
        codec,
        mic_gain,
        live_audio,
        dtmf,
        dtmf_mode,
        hold_ms,
        transfer,
        wav_in,
        wav_out,
        json_report,
        verbosity,
    }))
}

fn parse_listen_args(
    args: &[String],
    initial_verbosity: Verbosity,
    env_password: Option<&str>,
) -> Result<ParseOutcome<ListenCliArgs>, CliError> {
    let mut server: Option<String> = None;
    let mut user: Option<String> = None;
    let mut password: Option<String> = None;
    let mut transport = SipTransport::Udp;
    let mut srtp_mode = SrtpMode::Disabled;
    let mut tls_ca: Option<String> = None;
    let mut tls_server_name: Option<String> = None;
    let mut tls_insecure = false;
    let mut duration_ms: u64 = 10_000;
    let mut codec = CodecChoice::Opus;
    let mut mic_gain: f32 = 4.0;
    let mut live_audio = false;
    let mut mwi_mode = MwiMode::UnsolicitedOnly;
    let mut wav_out: Option<String> = None;
    let mut json_report: Option<String> = None;
    let mut verbosity = initial_verbosity;

    let mut i = 0;
    while i < args.len() {
        let flag = args[i].as_str();
        match flag {
            "-h" | "--help" => return Ok(ParseOutcome::Help(USAGE_LISTEN)),
            "-q" | "--quiet" => verbosity.set_quiet(),
            "-v" | "--verbose" => verbosity.set_verbose(),
            "-s" | "--server" => server = Some(next_arg_value(args, &mut i, "--server", "listen")?),
            "-u" | "--user" => user = Some(next_arg_value(args, &mut i, "--user", "listen")?),
            "-p" | "--password" => {
                password = Some(next_arg_value(args, &mut i, "--password", "listen")?)
            }
            "--transport" => {
                let val = next_arg_value(args, &mut i, "--transport", "listen")?;
                transport =
                    parse_transport_arg(&val).map_err(|e| CliError::usage(Some("listen"), e))?;
            }
            "--srtp" => {
                let val = next_arg_value(args, &mut i, "--srtp", "listen")?;
                srtp_mode = SrtpMode::parse(&val)
                    .map_err(|e| CliError::usage(Some("listen"), e.to_string()))?;
            }
            "--tls-ca" => tls_ca = Some(next_arg_value(args, &mut i, "--tls-ca", "listen")?),
            "--tls-server-name" => {
                tls_server_name = Some(next_arg_value(args, &mut i, "--tls-server-name", "listen")?)
            }
            "--tls-insecure" => tls_insecure = true,
            "-d" | "--duration-ms" => {
                let raw = next_arg_value(args, &mut i, "--duration-ms", "listen")?;
                duration_ms = raw.parse::<u64>().map_err(|_| {
                    CliError::usage(Some("listen"), format!("invalid --duration-ms '{raw}'"))
                })?;
            }
            "-c" | "--codec" => {
                let val = next_arg_value(args, &mut i, "--codec", "listen")?;
                codec = CodecChoice::parse(&val).map_err(|e| CliError::usage(Some("listen"), e))?;
            }
            "--mic-gain" => {
                let val = next_arg_value(args, &mut i, "--mic-gain", "listen")?;
                mic_gain = parse_mic_gain(&val).map_err(|e| CliError::usage(Some("listen"), e))?;
            }
            "--live-audio" => live_audio = true,
            "--mwi" => {
                let val = next_arg_value(args, &mut i, "--mwi", "listen")?;
                mwi_mode = parse_mwi_mode_arg(&val, true)
                    .map_err(|e| CliError::usage(Some("listen"), e))?;
            }
            "--wav-out" => wav_out = Some(next_arg_value(args, &mut i, "--wav-out", "listen")?),
            "--json-report" => {
                json_report = Some(next_arg_value(args, &mut i, "--json-report", "listen")?)
            }
            other => {
                return Err(CliError::usage(
                    Some("listen"),
                    format!("unknown argument '{other}'"),
                ));
            }
        }
        i += 1;
    }

    Ok(ParseOutcome::Run(ListenCliArgs {
        server: server.ok_or_else(|| CliError::usage(Some("listen"), "missing --server"))?,
        user: user.ok_or_else(|| CliError::usage(Some("listen"), "missing --user"))?,
        password: resolve_password(password, env_password, "listen")?,
        transport,
        srtp_mode,
        tls_ca,
        tls_server_name,
        tls_insecure,
        duration_ms,
        codec,
        mic_gain,
        live_audio,
        mwi_mode,
        wav_out,
        json_report,
        verbosity,
    }))
}

fn parse_mwi_args(
    args: &[String],
    initial_verbosity: Verbosity,
    env_password: Option<&str>,
) -> Result<ParseOutcome<MwiCliArgs>, CliError> {
    let mut server: Option<String> = None;
    let mut user: Option<String> = None;
    let mut password: Option<String> = None;
    let mut transport = SipTransport::Udp;
    let mut tls_ca: Option<String> = None;
    let mut tls_server_name: Option<String> = None;
    let mut tls_insecure = false;
    let mut mwi_mode = MwiMode::Auto;
    let mut mwi_target: Option<String> = None;
    let mut wait_ms: u64 = 3000;
    let mut watch = false;
    let mut json = false;
    let mut verbosity = initial_verbosity;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "-h" | "--help" => return Ok(ParseOutcome::Help(USAGE_MWI)),
            "-q" | "--quiet" => verbosity.set_quiet(),
            "-v" | "--verbose" => verbosity.set_verbose(),
            "-s" | "--server" => server = Some(next_arg_value(args, &mut i, "--server", "mwi")?),
            "-u" | "--user" => user = Some(next_arg_value(args, &mut i, "--user", "mwi")?),
            "-p" | "--password" => {
                password = Some(next_arg_value(args, &mut i, "--password", "mwi")?)
            }
            "--transport" => {
                let val = next_arg_value(args, &mut i, "--transport", "mwi")?;
                transport =
                    parse_transport_arg(&val).map_err(|e| CliError::usage(Some("mwi"), e))?;
            }
            "--tls-ca" => tls_ca = Some(next_arg_value(args, &mut i, "--tls-ca", "mwi")?),
            "--tls-server-name" => {
                tls_server_name = Some(next_arg_value(args, &mut i, "--tls-server-name", "mwi")?)
            }
            "--tls-insecure" => tls_insecure = true,
            "--mode" => {
                let val = next_arg_value(args, &mut i, "--mode", "mwi")?;
                mwi_mode =
                    parse_mwi_mode_arg(&val, false).map_err(|e| CliError::usage(Some("mwi"), e))?;
            }
            "--mwi-target" => {
                mwi_target = Some(next_arg_value(args, &mut i, "--mwi-target", "mwi")?)
            }
            "--wait-ms" => {
                let raw = next_arg_value(args, &mut i, "--wait-ms", "mwi")?;
                wait_ms = raw.parse::<u64>().map_err(|_| {
                    CliError::usage(Some("mwi"), format!("invalid --wait-ms '{raw}'"))
                })?;
            }
            "--watch" => watch = true,
            "--json" => json = true,
            other => {
                return Err(CliError::usage(
                    Some("mwi"),
                    format!("unknown argument '{other}'"),
                ));
            }
        }
        i += 1;
    }

    Ok(ParseOutcome::Run(MwiCliArgs {
        server: server.ok_or_else(|| CliError::usage(Some("mwi"), "missing --server"))?,
        user: user.ok_or_else(|| CliError::usage(Some("mwi"), "missing --user"))?,
        password: resolve_password(password, env_password, "mwi")?,
        transport,
        tls_ca,
        tls_server_name,
        tls_insecure,
        mwi_mode,
        mwi_target,
        wait_ms,
        watch,
        json,
        verbosity,
    }))
}

fn parse_message_args(
    args: &[String],
    initial_verbosity: Verbosity,
    env_password: Option<&str>,
) -> Result<ParseOutcome<MessageCliArgs>, CliError> {
    let mut server: Option<String> = None;
    let mut domain: Option<String> = None;
    let mut user: Option<String> = None;
    let mut password: Option<String> = None;
    let mut target: Option<String> = None;
    let mut text: Option<String> = None;
    let mut transport = SipTransport::Udp;
    let mut tls_ca: Option<String> = None;
    let mut tls_server_name: Option<String> = None;
    let mut tls_insecure = false;
    let mut wait_reply_secs: u64 = 0;
    let mut verbosity = initial_verbosity;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "-h" | "--help" => return Ok(ParseOutcome::Help(USAGE_MESSAGE)),
            "-q" | "--quiet" => verbosity.set_quiet(),
            "-v" | "--verbose" => verbosity.set_verbose(),
            "-s" | "--server" | "--registrar" => {
                server = Some(next_arg_value(args, &mut i, "--server", "message")?)
            }
            "--domain" => domain = Some(next_arg_value(args, &mut i, "--domain", "message")?),
            "-u" | "--user" | "--username" => {
                user = Some(next_arg_value(args, &mut i, "--user", "message")?)
            }
            "-p" | "--password" => {
                password = Some(next_arg_value(args, &mut i, "--password", "message")?)
            }
            "--target" => target = Some(next_arg_value(args, &mut i, "--target", "message")?),
            "--text" => text = Some(next_arg_value(args, &mut i, "--text", "message")?),
            "--transport" => {
                let val = next_arg_value(args, &mut i, "--transport", "message")?;
                transport =
                    parse_transport_arg(&val).map_err(|e| CliError::usage(Some("message"), e))?;
            }
            "--tls-ca" => tls_ca = Some(next_arg_value(args, &mut i, "--tls-ca", "message")?),
            "--tls-server-name" => {
                tls_server_name = Some(next_arg_value(
                    args,
                    &mut i,
                    "--tls-server-name",
                    "message",
                )?)
            }
            "--tls-insecure" => tls_insecure = true,
            "--wait-reply-secs" => {
                let raw = next_arg_value(args, &mut i, "--wait-reply-secs", "message")?;
                wait_reply_secs = raw.parse::<u64>().map_err(|_| {
                    CliError::usage(
                        Some("message"),
                        format!("invalid --wait-reply-secs '{raw}'"),
                    )
                })?;
            }
            other => {
                return Err(CliError::usage(
                    Some("message"),
                    format!("unknown argument '{other}'"),
                ));
            }
        }
        i += 1;
    }

    Ok(ParseOutcome::Run(MessageCliArgs {
        server: server.ok_or_else(|| CliError::usage(Some("message"), "missing --server"))?,
        domain,
        user: user.ok_or_else(|| CliError::usage(Some("message"), "missing --user"))?,
        password: resolve_password(password, env_password, "message")?,
        target: target.ok_or_else(|| CliError::usage(Some("message"), "missing --target"))?,
        text: text.ok_or_else(|| CliError::usage(Some("message"), "missing --text"))?,
        transport,
        tls_ca,
        tls_server_name,
        tls_insecure,
        wait_reply_secs,
        verbosity,
    }))
}

fn parse_analyze_args(
    args: &[String],
    initial_verbosity: Verbosity,
) -> Result<ParseOutcome<AnalyzeCliArgs>, CliError> {
    let mut wav_path: Option<String> = None;
    let mut tone_hz: Option<u32> = None;
    let mut verbosity = initial_verbosity;
    let mut i = 0;

    while i < args.len() {
        match args[i].as_str() {
            "-h" | "--help" => return Ok(ParseOutcome::Help(USAGE_ANALYZE)),
            "-q" | "--quiet" => verbosity.set_quiet(),
            "-v" | "--verbose" => verbosity.set_verbose(),
            "--wav" => wav_path = Some(next_arg_value(args, &mut i, "--wav", "analyze")?),
            "--tone-hz" => {
                let raw = next_arg_value(args, &mut i, "--tone-hz", "analyze")?;
                tone_hz = Some(raw.parse::<u32>().map_err(|_| {
                    CliError::usage(Some("analyze"), format!("invalid --tone-hz '{raw}'"))
                })?);
            }
            other => {
                return Err(CliError::usage(
                    Some("analyze"),
                    format!("unknown argument '{other}'"),
                ));
            }
        }
        i += 1;
    }

    Ok(ParseOutcome::Run(AnalyzeCliArgs {
        wav_path: wav_path.ok_or_else(|| CliError::usage(Some("analyze"), "missing --wav"))?,
        tone_hz,
        verbosity,
    }))
}

fn parse_selftest_args(
    args: &[String],
    initial_verbosity: Verbosity,
    env_password: Option<&str>,
) -> Result<ParseOutcome<SelftestCliArgs>, CliError> {
    let mut server: Option<String> = None;
    let mut user: Option<String> = None;
    let mut password: Option<String> = None;
    let mut duration_ms: u64 = 800;
    let mut verbosity = initial_verbosity;
    let mut i = 0;

    while i < args.len() {
        match args[i].as_str() {
            "-h" | "--help" => return Ok(ParseOutcome::Help(USAGE_SELFTEST)),
            "-q" | "--quiet" => verbosity.set_quiet(),
            "-v" | "--verbose" => verbosity.set_verbose(),
            "-s" | "--server" => {
                server = Some(next_arg_value(args, &mut i, "--server", "selftest")?)
            }
            "-u" | "--user" => user = Some(next_arg_value(args, &mut i, "--user", "selftest")?),
            "-p" | "--password" => {
                password = Some(next_arg_value(args, &mut i, "--password", "selftest")?)
            }
            "-d" | "--duration-ms" => {
                let raw = next_arg_value(args, &mut i, "--duration-ms", "selftest")?;
                duration_ms = raw.parse::<u64>().map_err(|_| {
                    CliError::usage(Some("selftest"), format!("invalid --duration-ms '{raw}'"))
                })?;
            }
            other => {
                return Err(CliError::usage(
                    Some("selftest"),
                    format!("unknown argument '{other}'"),
                ));
            }
        }
        i += 1;
    }

    Ok(ParseOutcome::Run(SelftestCliArgs {
        server: server.ok_or_else(|| CliError::usage(Some("selftest"), "missing --server"))?,
        user: user.ok_or_else(|| CliError::usage(Some("selftest"), "missing --user"))?,
        password: resolve_password(password, env_password, "selftest")?,
        duration_ms,
        verbosity,
    }))
}

fn parse_interop_args(
    args: &[String],
    initial_verbosity: Verbosity,
) -> Result<ParseOutcome<InteropCliArgs>, CliError> {
    let mut asterisk = "asterisk:5060".to_string();
    let mut freeswitch = "freeswitch:5060".to_string();
    let mut kamailio = "kamailio:5060".to_string();
    let mut duration_ms: u64 = 500;
    let mut verbosity = initial_verbosity;
    let mut i = 0;

    while i < args.len() {
        match args[i].as_str() {
            "-h" | "--help" => return Ok(ParseOutcome::Help(USAGE_INTEROP)),
            "-q" | "--quiet" => verbosity.set_quiet(),
            "-v" | "--verbose" => verbosity.set_verbose(),
            "--asterisk" => {
                asterisk = next_arg_value(args, &mut i, "--asterisk", "interop")?;
            }
            "--freeswitch" => {
                freeswitch = next_arg_value(args, &mut i, "--freeswitch", "interop")?;
            }
            "--kamailio" => {
                kamailio = next_arg_value(args, &mut i, "--kamailio", "interop")?;
            }
            "-d" | "--duration-ms" => {
                let raw = next_arg_value(args, &mut i, "--duration-ms", "interop")?;
                duration_ms = raw.parse::<u64>().map_err(|_| {
                    CliError::usage(Some("interop"), format!("invalid --duration-ms '{raw}'"))
                })?;
            }
            other => {
                return Err(CliError::usage(
                    Some("interop"),
                    format!("unknown argument '{other}'"),
                ));
            }
        }
        i += 1;
    }

    Ok(ParseOutcome::Run(InteropCliArgs {
        asterisk,
        freeswitch,
        kamailio,
        duration_ms,
        verbosity,
    }))
}

fn parse_cli_invocation(
    raw_args: &[String],
    env_password: Option<&str>,
) -> Result<CliInvocation, CliError> {
    let args = expand_gnu_args(raw_args);
    let mut verbosity = Verbosity::default();
    let mut idx = 0;

    while idx < args.len() {
        let arg = args[idx].as_str();
        if !arg.starts_with('-') {
            break;
        }
        match arg {
            "-h" | "--help" => return Ok(CliInvocation::Print(USAGE_TOP)),
            "-V" | "--version" => return Ok(CliInvocation::Version),
            "-q" | "--quiet" => verbosity.set_quiet(),
            "-v" | "--verbose" => verbosity.set_verbose(),
            other => {
                return Err(CliError::usage(
                    None,
                    format!("unknown global option '{other}'"),
                ));
            }
        }
        idx += 1;
    }

    if idx >= args.len() {
        return Ok(CliInvocation::Print(USAGE_TOP));
    }

    let sub = args[idx].as_str();
    let rest = &args[idx + 1..];
    if sub == "help" {
        return match rest.first().map(String::as_str) {
            None | Some("-h") | Some("--help") => Ok(CliInvocation::Print(USAGE_TOP)),
            Some(cmd) => match usage_for_subcommand(cmd) {
                Some(text) => Ok(CliInvocation::Print(text)),
                None => Err(CliError::usage(None, format!("unknown subcommand '{cmd}'"))),
            },
        };
    }

    match sub {
        "call" => match parse_call_args(rest, verbosity, env_password)? {
            ParseOutcome::Help(text) => Ok(CliInvocation::Print(text)),
            ParseOutcome::Run(parsed) => Ok(CliInvocation::Run(Box::new(CliCommand::Call(parsed)))),
        },
        "listen" => match parse_listen_args(rest, verbosity, env_password)? {
            ParseOutcome::Help(text) => Ok(CliInvocation::Print(text)),
            ParseOutcome::Run(parsed) => {
                Ok(CliInvocation::Run(Box::new(CliCommand::Listen(parsed))))
            }
        },
        "mwi" => match parse_mwi_args(rest, verbosity, env_password)? {
            ParseOutcome::Help(text) => Ok(CliInvocation::Print(text)),
            ParseOutcome::Run(parsed) => Ok(CliInvocation::Run(Box::new(CliCommand::Mwi(parsed)))),
        },
        "message" => match parse_message_args(rest, verbosity, env_password)? {
            ParseOutcome::Help(text) => Ok(CliInvocation::Print(text)),
            ParseOutcome::Run(parsed) => {
                Ok(CliInvocation::Run(Box::new(CliCommand::Message(parsed))))
            }
        },
        "analyze" => match parse_analyze_args(rest, verbosity)? {
            ParseOutcome::Help(text) => Ok(CliInvocation::Print(text)),
            ParseOutcome::Run(parsed) => {
                Ok(CliInvocation::Run(Box::new(CliCommand::Analyze(parsed))))
            }
        },
        "selftest" => match parse_selftest_args(rest, verbosity, env_password)? {
            ParseOutcome::Help(text) => Ok(CliInvocation::Print(text)),
            ParseOutcome::Run(parsed) => {
                Ok(CliInvocation::Run(Box::new(CliCommand::Selftest(parsed))))
            }
        },
        "interop" => match parse_interop_args(rest, verbosity)? {
            ParseOutcome::Help(text) => Ok(CliInvocation::Print(text)),
            ParseOutcome::Run(parsed) => {
                Ok(CliInvocation::Run(Box::new(CliCommand::Interop(parsed))))
            }
        },
        other => Err(CliError::usage(
            None,
            format!("unknown subcommand '{other}'"),
        )),
    }
}

fn resolve_server_addr(server: &str, transport: SipTransport) -> Result<SocketAddr, CliError> {
    let target = if server.contains(':') {
        server.to_string()
    } else {
        format!("{server}:{}", transport.default_port())
    };
    target
        .to_socket_addrs()
        .map_err(|e| CliError::runtime(format!("failed to resolve '{target}': {e}")))?
        .next()
        .ok_or_else(|| CliError::runtime(format!("no socket addresses resolved for '{target}'")))
}

fn build_audio_port(
    live_audio: bool,
    mic_gain: f32,
    tx_wav: WavPcm16,
    record_rx: bool,
) -> (Box<dyn AudioPort>, AudioInspector) {
    if live_audio {
        let (port, handle) = LiveLinuxAudioPort::spawn_with_options(mic_gain, record_rx);
        (Box::new(port), AudioInspector::Live(handle))
    } else {
        let (port, handle) = WavAudioPort::new_with_recording(tx_wav, true, record_rx);
        (Box::new(port), AudioInspector::Wav(handle))
    }
}

fn log_engine_event(ev: &EngineEvent) {
    match ev {
        EngineEvent::RegistrationChanged(state) => {
            eprintln!("[bmsip] registration: {state:?}");
        }
        EngineEvent::VoicemailUpdated {
            messages_waiting,
            message_account,
            new_messages,
            old_messages,
            urgent_new,
            urgent_old,
        } => {
            eprintln!(
                "[bmsip] mwi: waiting={messages_waiting} new={new_messages} old={old_messages} urgent={urgent_new}/{urgent_old} account={}",
                message_account.as_deref().unwrap_or("-")
            );
        }
        EngineEvent::BlfUpdated {
            target_uri,
            status,
            remote_uri,
            remote_display,
            pickup_replaces,
            note,
        } => {
            eprintln!(
                "[bmsip] blf: target={target_uri} status={status} remote={} display={} replaces={} note={}",
                remote_uri.as_deref().unwrap_or("-"),
                remote_display.as_deref().unwrap_or("-"),
                pickup_replaces.is_some(),
                note.as_deref().unwrap_or("-")
            );
        }
        EngineEvent::OutboundCallStarted { call_id } => {
            eprintln!("[bmsip] call started: {call_id}");
        }
        EngineEvent::IncomingCall { call_id, from, to } => {
            eprintln!("[bmsip] incoming call: {call_id} from={from} to={to}");
        }
        EngineEvent::CallRinging {
            call_id,
            status_code,
        } => {
            eprintln!("[bmsip] ringing: {call_id} ({status_code})");
        }
        EngineEvent::EarlyMediaStarted {
            call_id,
            codec,
            remote_rtp,
        } => {
            eprintln!("[bmsip] early media: {call_id} codec={codec} remote_rtp={remote_rtp}");
        }
        EngineEvent::CallEstablished {
            call_id,
            codec,
            remote_rtp,
        } => {
            eprintln!("[bmsip] established: {call_id} codec={codec} remote_rtp={remote_rtp}");
        }
        EngineEvent::CallMediaUpdated {
            call_id,
            remote_rtp,
        } => {
            eprintln!("[bmsip] media updated: {call_id} remote_rtp={remote_rtp}");
        }
        EngineEvent::CallHoldChanged {
            call_id,
            local_hold,
            remote_hold,
        } => {
            eprintln!("[bmsip] hold changed: {call_id} local={local_hold} remote={remote_hold}");
        }
        EngineEvent::CallTransferRequested { call_id, refer_to } => {
            eprintln!("[bmsip] transfer requested: {call_id} refer_to={refer_to}");
        }
        EngineEvent::TransferStatus {
            call_id,
            status_code,
            reason,
            terminated,
        } => {
            eprintln!(
                "[bmsip] transfer status: {call_id} {status_code} {reason} terminated={terminated}"
            );
        }
        EngineEvent::DtmfReceived { call_id, digit } => {
            eprintln!("[bmsip] dtmf received: {call_id} '{}'", digit.to_char());
        }
        EngineEvent::MessageStatus {
            message_id,
            status,
            status_code,
            reason,
        } => {
            eprintln!(
                "[bmsip] message status: id={message_id} status={status:?} code={status_code:?} reason={reason}"
            );
        }
        EngineEvent::MessageReceived {
            from,
            content_type,
            body,
            call_id,
            ..
        } => {
            eprintln!(
                "[bmsip] message received: from={from} ct={content_type} call_id={call_id:?} body={body:?}"
            );
        }
        EngineEvent::CallTerminated {
            call_id,
            status_code,
            reason,
            answered_elsewhere,
            ..
        } => {
            eprintln!(
                "[bmsip] terminated: {call_id} status={status_code:?} answered_elsewhere={answered_elsewhere} reason={reason}"
            );
        }
        EngineEvent::Suspended => eprintln!("[bmsip] suspended"),
        EngineEvent::Resumed { local_sip_addr } => {
            eprintln!("[bmsip] resumed: {local_sip_addr}");
        }
        EngineEvent::NetworkUpdated { local_sip_addr } => {
            eprintln!("[bmsip] network updated: {local_sip_addr}");
        }
        EngineEvent::TelemetryExported { call_id, .. } => {
            eprintln!("[bmsip] telemetry exported: {call_id:?}");
        }
        EngineEvent::Warning(msg) => {
            eprintln!("[bmsip] warning: {msg}");
        }
        EngineEvent::Stopped => eprintln!("[bmsip] engine stopped"),
    }
}

fn register_and_wait(engine: &SipEngine, verbose: bool) -> Result<Vec<VoicemailSummary>, CliError> {
    engine
        .send_command(EngineCommand::Register)
        .map_err(|e| CliError::runtime(e.to_string()))?;

    let mut early_mwi = Vec::new();
    let reg_deadline = Instant::now() + Duration::from_secs(10);
    while Instant::now() < reg_deadline {
        if is_interrupted() {
            return Err(CliError::Interrupted);
        }
        if let Some(ev) = engine.recv_event_timeout(Duration::from_millis(50)) {
            if verbose {
                log_engine_event(&ev);
            }
            match ev {
                EngineEvent::RegistrationChanged(RegistrationState::Registered { .. }) => {
                    return Ok(early_mwi);
                }
                EngineEvent::RegistrationChanged(RegistrationState::Failed { reason, .. }) => {
                    return Err(CliError::runtime(format!(
                        "SIP registration failed: {reason}"
                    )));
                }
                EngineEvent::VoicemailUpdated {
                    messages_waiting,
                    message_account,
                    new_messages,
                    old_messages,
                    urgent_new,
                    urgent_old,
                } => {
                    early_mwi.push(VoicemailSummary {
                        messages_waiting,
                        message_account,
                        new_messages,
                        old_messages,
                        urgent_new,
                        urgent_old,
                    });
                }
                _ => {}
            }
        }
    }
    Err(CliError::runtime("SIP registration timed out"))
}

fn wait_unregister_and_shutdown(engine: SipEngine, verbose: bool, timeout_ms: u64) {
    let _ = engine.send_command(EngineCommand::Unregister);
    let unreg_deadline = Instant::now() + Duration::from_millis(timeout_ms);
    while Instant::now() < unreg_deadline {
        if let Some(ev) = engine.recv_event_timeout(Duration::from_millis(50)) {
            if verbose {
                log_engine_event(&ev);
            }
            if matches!(
                ev,
                EngineEvent::RegistrationChanged(RegistrationState::Unregistered)
                    | EngineEvent::Stopped
            ) {
                break;
            }
        }
    }
    let _ = engine.shutdown();
}

#[allow(clippy::too_many_arguments)]
fn unregister_and_shutdown(
    engine: SipEngine,
    inspector: &AudioInspector,
    wav_out: Option<&str>,
    json_report: Option<&str>,
    black_box_json: Option<&str>,
    target_tone_hz: Option<u32>,
    verbosity: Verbosity,
    interrupted: bool,
) -> Result<WavPcm16, CliError> {
    let unreg_timeout_ms = if interrupted { 1500 } else { 4000 };
    wait_unregister_and_shutdown(engine, verbosity.verbose, unreg_timeout_ms);

    let rx_wav = inspector.recorded_wav();
    if !verbosity.quiet {
        if rx_wav.samples.is_empty() && wav_out.is_none() {
            println!("RX WAV recording disabled for live audio (pass --wav-out to record)");
        } else {
            println!(
                "Recorded RX samples: {} (RMS energy: {})",
                rx_wav.samples.len(),
                rx_wav.rms_energy()
            );
            let report = analyzer::analyze_wav(&rx_wav, target_tone_hz);
            println!("{}", report.format_oneliner());
        }
    }

    if let Some(path) = wav_out {
        std::fs::write(path, rx_wav.encode())
            .map_err(|e| CliError::runtime(format!("failed to write WAV '{path}': {e}")))?;
    }
    if let (Some(path), Some(json)) = (json_report, black_box_json) {
        std::fs::write(path, json)
            .map_err(|e| CliError::runtime(format!("failed to write JSON report '{path}': {e}")))?;
    }
    Ok(rx_wav)
}

enum PumpOutcome {
    Completed,
    RemoteTerminated { black_box_json: String },
    Interrupted,
}

fn pump_active_call(
    engine: &SipEngine,
    call_id: &str,
    duration: Duration,
    verbosity: Verbosity,
) -> PumpOutcome {
    let until = Instant::now() + duration;
    while Instant::now() < until {
        if is_interrupted() {
            return PumpOutcome::Interrupted;
        }
        if let Some(ev) = engine.recv_event_timeout(Duration::from_millis(50)) {
            if verbosity.verbose {
                log_engine_event(&ev);
            }
            match ev {
                EngineEvent::DtmfReceived {
                    call_id: cid,
                    digit,
                } if cid == call_id => {
                    if !verbosity.quiet {
                        println!("DTMF received: '{}'", digit.to_char());
                    }
                }
                EngineEvent::CallTerminated {
                    call_id: cid,
                    black_box_json,
                    reason,
                    ..
                } if cid == call_id => {
                    if !verbosity.quiet {
                        println!("Call terminated: {reason}");
                    }
                    return PumpOutcome::RemoteTerminated { black_box_json };
                }
                _ => {}
            }
        }
    }
    if is_interrupted() {
        PumpOutcome::Interrupted
    } else {
        PumpOutcome::Completed
    }
}

fn wait_call_terminated(
    engine: &SipEngine,
    call_id: &str,
    timeout: Duration,
    verbosity: Verbosity,
) -> Option<String> {
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        if let Some(ev) = engine.recv_event_timeout(Duration::from_millis(50)) {
            if verbosity.verbose {
                log_engine_event(&ev);
            }
            if let EngineEvent::CallTerminated {
                call_id: cid,
                black_box_json,
                reason,
                ..
            } = ev
            {
                if cid == call_id {
                    if !verbosity.quiet {
                        println!("Call terminated: {reason}");
                    }
                    return Some(black_box_json);
                }
            }
        }
    }
    None
}

#[allow(clippy::too_many_arguments)]
fn execute_outbound_session(
    server: &str,
    user: &str,
    password: &str,
    target: &str,
    transport: SipTransport,
    srtp_mode: SrtpMode,
    tls_config: TlsConfig,
    duration_ms: u64,
    codec: CodecChoice,
    mic_gain: f32,
    live_audio: bool,
    dtmf_digits: &[DtmfDigit],
    dtmf_mode: DtmfMode,
    hold_ms: Option<u64>,
    transfer_target: Option<&SipUri>,
    tx_wav: WavPcm16,
    wav_out: Option<&str>,
    json_report: Option<&str>,
    target_tone_hz: Option<u32>,
    verbosity: Verbosity,
) -> Result<(String, WavPcm16), CliError> {
    let registrar_addr = resolve_server_addr(server, transport)?;
    let server_host = server.split(':').next().unwrap_or(server);
    let registrar_uri =
        SipUri::parse(&format!("sip:{server}")).map_err(|e| CliError::runtime(e.to_string()))?;
    let target_uri = SipUri::parse(target).map_err(|e| CliError::runtime(e.to_string()))?;

    let mut ua_cfg = UaConfig::new(user, password, server_host, registrar_uri, "0.0.0.0", 0)
        .with_transport(transport)
        .with_srtp_mode(srtp_mode);
    ua_cfg.supported_codecs = codec.supported_codecs();
    let eng_cfg = EngineConfig::new(ua_cfg, registrar_addr, IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0)
        .with_tls_config(tls_config);

    let record_rx = !live_audio || wav_out.is_some();
    let (audio_port, inspector) = build_audio_port(live_audio, mic_gain, tx_wav, record_rx);
    let engine =
        SipEngine::spawn(eng_cfg, audio_port).map_err(|e| CliError::runtime(e.to_string()))?;

    if let Err(err) = register_and_wait(&engine, verbosity.verbose) {
        wait_unregister_and_shutdown(engine, verbosity.verbose, 1500);
        return Err(err);
    }

    if let Err(err) = engine.send_command(EngineCommand::Dial { target_uri }) {
        wait_unregister_and_shutdown(engine, verbosity.verbose, 1500);
        return Err(CliError::runtime(err.to_string()));
    }

    let mut active_call_id: Option<String> = None;
    let mut established_codec: Option<String> = None;
    let call_deadline = Instant::now() + Duration::from_secs(12);

    while Instant::now() < call_deadline {
        if is_interrupted() {
            if verbosity.verbose || !verbosity.quiet {
                eprintln!("[bmsip] Signal received, cancelling call and unregistering...");
            }
            if let Some(cid) = active_call_id {
                let _ = engine.send_command(EngineCommand::Hangup {
                    call_id: cid.clone(),
                });
                let _ = wait_call_terminated(&engine, &cid, Duration::from_millis(1000), verbosity);
            }
            wait_unregister_and_shutdown(engine, verbosity.verbose, 1500);
            return Err(CliError::Interrupted);
        }
        if let Some(ev) = engine.recv_event_timeout(Duration::from_millis(50)) {
            if verbosity.verbose {
                log_engine_event(&ev);
            }
            match ev {
                EngineEvent::OutboundCallStarted { call_id } => {
                    active_call_id = Some(call_id);
                }
                EngineEvent::EarlyMediaStarted {
                    codec: neg_codec,
                    remote_rtp,
                    ..
                } => {
                    if !verbosity.quiet {
                        println!("Early media started: codec={neg_codec}, remote_rtp={remote_rtp}");
                    }
                }
                EngineEvent::CallEstablished {
                    codec: neg_codec,
                    remote_rtp,
                    ..
                } => {
                    if !verbosity.quiet {
                        println!("Call established: codec={neg_codec}, remote_rtp={remote_rtp}");
                    }
                    established_codec = Some(neg_codec);
                    break;
                }
                EngineEvent::CallTerminated { reason, .. } => {
                    wait_unregister_and_shutdown(engine, verbosity.verbose, 1500);
                    return Err(CliError::runtime(format!(
                        "call terminated before answer: {reason}"
                    )));
                }
                _ => {}
            }
        }
    }

    let negotiated_codec = match established_codec {
        Some(c) => c,
        None => {
            if let Some(cid) = active_call_id {
                let _ = engine.send_command(EngineCommand::Hangup { call_id: cid });
            }
            wait_unregister_and_shutdown(engine, verbosity.verbose, 1500);
            return Err(CliError::runtime("outbound call setup timed out"));
        }
    };

    let call_id = match active_call_id {
        Some(cid) => cid,
        None => {
            wait_unregister_and_shutdown(engine, verbosity.verbose, 1500);
            return Err(CliError::runtime("missing call_id"));
        }
    };

    for &digit in dtmf_digits {
        let cmd = match dtmf_mode {
            DtmfMode::Rfc4733 => EngineCommand::SendDtmf {
                call_id: call_id.clone(),
                digit,
            },
            DtmfMode::Info => EngineCommand::SendInfoDtmf {
                call_id: call_id.clone(),
                digit,
                duration_ms: 160,
            },
        };
        let _ = engine.send_command(cmd);
    }

    let mut black_box_json: Option<String> = None;
    let mut remote_ended = false;
    let mut interrupted = false;

    if let Some(hms) = hold_ms {
        let pre_ms = (duration_ms / 2).max(100);
        match pump_active_call(&engine, &call_id, Duration::from_millis(pre_ms), verbosity) {
            PumpOutcome::Completed => {
                let _ = engine.send_command(EngineCommand::Hold {
                    call_id: call_id.clone(),
                });
                match pump_active_call(&engine, &call_id, Duration::from_millis(hms), verbosity) {
                    PumpOutcome::Completed => {
                        let _ = engine.send_command(EngineCommand::ResumeCall {
                            call_id: call_id.clone(),
                        });
                        let rem_ms = duration_ms.saturating_sub(pre_ms);
                        if rem_ms > 0 {
                            match pump_active_call(
                                &engine,
                                &call_id,
                                Duration::from_millis(rem_ms),
                                verbosity,
                            ) {
                                PumpOutcome::Completed => {}
                                PumpOutcome::RemoteTerminated { black_box_json: j } => {
                                    black_box_json = Some(j);
                                    remote_ended = true;
                                }
                                PumpOutcome::Interrupted => interrupted = true,
                            }
                        }
                    }
                    PumpOutcome::RemoteTerminated { black_box_json: j } => {
                        black_box_json = Some(j);
                        remote_ended = true;
                    }
                    PumpOutcome::Interrupted => interrupted = true,
                }
            }
            PumpOutcome::RemoteTerminated { black_box_json: j } => {
                black_box_json = Some(j);
                remote_ended = true;
            }
            PumpOutcome::Interrupted => interrupted = true,
        }
    } else {
        match pump_active_call(
            &engine,
            &call_id,
            Duration::from_millis(duration_ms),
            verbosity,
        ) {
            PumpOutcome::Completed => {}
            PumpOutcome::RemoteTerminated { black_box_json: j } => {
                black_box_json = Some(j);
                remote_ended = true;
            }
            PumpOutcome::Interrupted => interrupted = true,
        }
    }

    if !remote_ended && !interrupted {
        if let Some(target_uri) = transfer_target {
            let _ = engine.send_command(EngineCommand::Transfer {
                call_id: call_id.clone(),
                target_uri: target_uri.clone(),
            });
            match pump_active_call(&engine, &call_id, Duration::from_millis(150), verbosity) {
                PumpOutcome::Completed => {}
                PumpOutcome::RemoteTerminated { black_box_json: j } => {
                    black_box_json = Some(j);
                    remote_ended = true;
                }
                PumpOutcome::Interrupted => interrupted = true,
            }
        }
    }

    if interrupted && (verbosity.verbose || !verbosity.quiet) {
        eprintln!("[bmsip] Signal received, hanging up and unregistering...");
    }

    if !remote_ended {
        let _ = engine.send_command(EngineCommand::Hangup {
            call_id: call_id.clone(),
        });
        let bye_timeout = if interrupted {
            Duration::from_millis(1500)
        } else {
            Duration::from_secs(6)
        };
        black_box_json = wait_call_terminated(&engine, &call_id, bye_timeout, verbosity);
    }

    let rx_wav = unregister_and_shutdown(
        engine,
        &inspector,
        wav_out,
        json_report,
        black_box_json.as_deref(),
        target_tone_hz,
        verbosity,
        interrupted,
    )?;

    if interrupted {
        return Err(CliError::Interrupted);
    }
    Ok((negotiated_codec, rx_wav))
}

fn run_call(cli: CallCliArgs) -> Result<(), CliError> {
    let dtmf_digits: Vec<DtmfDigit> = match &cli.dtmf {
        Some(s) => s
            .chars()
            .map(DtmfDigit::from_char)
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| CliError::usage(Some("call"), e.to_string()))?,
        None => Vec::new(),
    };

    let (tx_wav, target_tone) = match &cli.wav_in {
        Some(path) => {
            let bytes = std::fs::read(path)
                .map_err(|e| CliError::runtime(format!("read '{path}': {e}")))?;
            (
                WavPcm16::decode(&bytes).map_err(|e| CliError::runtime(e.to_string()))?,
                None,
            )
        }
        None => {
            let sample_rate = if cli.live_audio {
                48_000
            } else {
                cli.codec.default_wav_sample_rate_hz()
            };
            let wav = WavPcm16::generate_sine_wave(
                sample_rate,
                cli.tone_hz,
                (cli.duration_ms + 500) as u32,
                12000,
            );
            let tone = if cli.live_audio {
                None
            } else {
                Some(cli.tone_hz)
            };
            (wav, tone)
        }
    };

    let transfer_uri = match &cli.transfer {
        Some(raw) => Some(SipUri::parse(raw).map_err(|e| {
            CliError::usage(Some("call"), format!("invalid --transfer '{raw}': {e}"))
        })?),
        None => None,
    };

    let tls_config = build_tls_config(
        cli.tls_ca.as_deref(),
        cli.tls_server_name.as_deref(),
        cli.tls_insecure,
    )?;

    execute_outbound_session(
        &cli.server,
        &cli.user,
        &cli.password,
        &cli.target,
        cli.transport,
        cli.srtp_mode,
        tls_config,
        cli.duration_ms,
        cli.codec,
        cli.mic_gain,
        cli.live_audio,
        &dtmf_digits,
        cli.dtmf_mode,
        cli.hold_ms,
        transfer_uri.as_ref(),
        tx_wav,
        cli.wav_out.as_deref(),
        cli.json_report.as_deref(),
        target_tone,
        cli.verbosity,
    )?;
    Ok(())
}

fn print_listen_mwi(mwi: &VoicemailSummary, quiet: bool) {
    if !quiet {
        println!(
            "Voicemail MWI: waiting={} new={} old={} account={}",
            mwi.messages_waiting,
            mwi.new_messages,
            mwi.old_messages,
            mwi.message_account.as_deref().unwrap_or("-")
        );
    }
}

fn run_listen(cli: ListenCliArgs) -> Result<(), CliError> {
    let tls_config = build_tls_config(
        cli.tls_ca.as_deref(),
        cli.tls_server_name.as_deref(),
        cli.tls_insecure,
    )?;
    let registrar_addr = resolve_server_addr(&cli.server, cli.transport)?;
    let server_host = cli.server.split(':').next().unwrap_or(&cli.server);
    let registrar_uri = SipUri::parse(&format!("sip:{}", cli.server))
        .map_err(|e| CliError::runtime(e.to_string()))?;

    let mut ua_cfg = UaConfig::new(
        cli.user,
        cli.password,
        server_host,
        registrar_uri,
        "0.0.0.0",
        0,
    )
    .with_transport(cli.transport)
    .with_srtp_mode(cli.srtp_mode)
    .with_mwi_mode(cli.mwi_mode);
    ua_cfg.supported_codecs = cli.codec.supported_codecs();
    let eng_cfg = EngineConfig::new(ua_cfg, registrar_addr, IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0)
        .with_tls_config(tls_config);

    let silence_rate = if cli.live_audio {
        48_000
    } else {
        cli.codec.default_wav_sample_rate_hz()
    };
    let silence_len = (silence_rate / 50) as usize;
    let record_rx = !cli.live_audio || cli.wav_out.is_some();
    let (audio_port, inspector) = build_audio_port(
        cli.live_audio,
        cli.mic_gain,
        WavPcm16::new(silence_rate, vec![0; silence_len]),
        record_rx,
    );
    let engine =
        SipEngine::spawn(eng_cfg, audio_port).map_err(|e| CliError::runtime(e.to_string()))?;

    let early_mwi = match register_and_wait(&engine, cli.verbosity.verbose) {
        Ok(mwi) => mwi,
        Err(err) => {
            wait_unregister_and_shutdown(engine, cli.verbosity.verbose, 1500);
            return Err(err);
        }
    };

    if !cli.verbosity.quiet {
        println!(
            "Listening for incoming calls on {}...",
            engine.local_sip_addr()
        );
    }
    for mwi in &early_mwi {
        print_listen_mwi(mwi, cli.verbosity.quiet);
    }

    let mut active_call_id: Option<String> = None;
    let mut hangup_at: Option<Instant> = None;
    let mut black_box_json: Option<String> = None;
    let mut interrupted = false;
    let overall_deadline = Instant::now() + Duration::from_secs(60);

    while Instant::now() < overall_deadline {
        if is_interrupted() {
            interrupted = true;
            if cli.verbosity.verbose || !cli.verbosity.quiet {
                eprintln!("[bmsip] Signal received, shutting down cleanly...");
            }
            if let Some(cid) = active_call_id.clone() {
                let _ = engine.send_command(EngineCommand::Hangup {
                    call_id: cid.clone(),
                });
                black_box_json =
                    wait_call_terminated(&engine, &cid, Duration::from_millis(1500), cli.verbosity);
            }
            break;
        }

        if let Some(deadline) = hangup_at {
            if Instant::now() >= deadline {
                if let Some(cid) = active_call_id.clone() {
                    let _ = engine.send_command(EngineCommand::Hangup { call_id: cid });
                    hangup_at = None;
                }
            }
        }

        if let Some(ev) = engine.recv_event_timeout(Duration::from_millis(50)) {
            if cli.verbosity.verbose {
                log_engine_event(&ev);
            }
            match ev {
                EngineEvent::IncomingCall { call_id, from, .. } if active_call_id.is_none() => {
                    if !cli.verbosity.quiet {
                        println!("Incoming call from {from} (call_id={call_id}), answering...");
                    }
                    active_call_id = Some(call_id.clone());
                    let _ = engine.send_command(EngineCommand::Ring {
                        call_id: call_id.clone(),
                    });
                    let _ = engine.send_command(EngineCommand::Answer { call_id });
                }
                EngineEvent::CallEstablished {
                    codec, remote_rtp, ..
                } => {
                    if !cli.verbosity.quiet {
                        println!("Call answered: codec={codec}, remote_rtp={remote_rtp}");
                    }
                    hangup_at = Some(Instant::now() + Duration::from_millis(cli.duration_ms));
                }
                EngineEvent::DtmfReceived { digit, .. } => {
                    if !cli.verbosity.quiet {
                        println!("DTMF received: '{}'", digit.to_char());
                    }
                }
                EngineEvent::VoicemailUpdated {
                    messages_waiting,
                    new_messages,
                    old_messages,
                    urgent_new,
                    urgent_old,
                    message_account,
                } => {
                    print_listen_mwi(
                        &VoicemailSummary {
                            messages_waiting,
                            message_account,
                            new_messages,
                            old_messages,
                            urgent_new,
                            urgent_old,
                        },
                        cli.verbosity.quiet,
                    );
                }
                EngineEvent::CallTerminated {
                    reason,
                    black_box_json: json,
                    ..
                } => {
                    if !cli.verbosity.quiet {
                        println!("Call terminated: {reason}");
                    }
                    black_box_json = Some(json);
                    break;
                }
                _ => {}
            }
        }
    }

    unregister_and_shutdown(
        engine,
        &inspector,
        cli.wav_out.as_deref(),
        cli.json_report.as_deref(),
        black_box_json.as_deref(),
        None,
        cli.verbosity,
        interrupted,
    )?;

    if interrupted {
        return Err(CliError::Interrupted);
    }
    Ok(())
}

fn json_escape(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len() + 2);
    out.push('"');
    for ch in raw.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c.is_control() => {
                use std::fmt::Write as _;
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

fn print_mwi_summary(mwi: &VoicemailSummary, json: bool) {
    if json {
        let acct = mwi
            .message_account
            .as_deref()
            .map(json_escape)
            .unwrap_or_else(|| "null".to_string());
        println!(
            "{{\"received\":true,\"messages_waiting\":{},\"new_messages\":{},\"old_messages\":{},\"urgent_new\":{},\"urgent_old\":{},\"message_account\":{}}}",
            mwi.messages_waiting,
            mwi.new_messages,
            mwi.old_messages,
            mwi.urgent_new,
            mwi.urgent_old,
            acct
        );
    } else {
        println!(
            "Messages-Waiting: {} | Voice-Message: {}/{} ({}/{}) | Account: {}",
            if mwi.messages_waiting { "yes" } else { "no" },
            mwi.new_messages,
            mwi.old_messages,
            mwi.urgent_new,
            mwi.urgent_old,
            mwi.message_account.as_deref().unwrap_or("-")
        );
    }
}

fn run_mwi(cli: MwiCliArgs) -> Result<(), CliError> {
    let tls_config = build_tls_config(
        cli.tls_ca.as_deref(),
        cli.tls_server_name.as_deref(),
        cli.tls_insecure,
    )?;
    let registrar_addr = resolve_server_addr(&cli.server, cli.transport)?;
    let server_host = cli.server.split(':').next().unwrap_or(&cli.server);
    let registrar_uri = SipUri::parse(&format!("sip:{}", cli.server))
        .map_err(|e| CliError::runtime(e.to_string()))?;
    let mwi_target_uri = match &cli.mwi_target {
        Some(raw) => Some(SipUri::parse(raw).map_err(|e| {
            CliError::usage(Some("mwi"), format!("invalid --mwi-target '{raw}': {e}"))
        })?),
        None => None,
    };

    let ua_cfg = UaConfig::new(
        cli.user,
        cli.password,
        server_host,
        registrar_uri,
        "0.0.0.0",
        0,
    )
    .with_transport(cli.transport)
    .with_mwi_mode(cli.mwi_mode)
    .with_mwi_target_uri(mwi_target_uri);

    let eng_cfg = EngineConfig::new(ua_cfg, registrar_addr, IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0)
        .with_tls_config(tls_config);

    let engine = SipEngine::spawn(eng_cfg, Box::new(NullAudioPort::default()))
        .map_err(|e| CliError::runtime(e.to_string()))?;

    let early_mwi = match register_and_wait(&engine, cli.verbosity.verbose) {
        Ok(mwi) => mwi,
        Err(err) => {
            wait_unregister_and_shutdown(engine, cli.verbosity.verbose, 1500);
            return Err(err);
        }
    };

    let mut latest: Option<VoicemailSummary> = None;
    for summary in early_mwi {
        print_mwi_summary(&summary, cli.json);
        latest = Some(summary);
    }

    let mut interrupted = false;
    if cli.watch || latest.is_none() {
        let infinite_watch = cli.watch && cli.wait_ms == 0;
        let deadline = Instant::now() + Duration::from_millis(cli.wait_ms);
        while infinite_watch || Instant::now() < deadline {
            if is_interrupted() {
                interrupted = true;
                if cli.verbosity.verbose || !cli.verbosity.quiet {
                    eprintln!("[bmsip] Signal received, shutting down MWI watcher...");
                }
                break;
            }
            if let Some(ev) = engine.recv_event_timeout(Duration::from_millis(50)) {
                if cli.verbosity.verbose {
                    log_engine_event(&ev);
                }
                match ev {
                    EngineEvent::VoicemailUpdated {
                        messages_waiting,
                        message_account,
                        new_messages,
                        old_messages,
                        urgent_new,
                        urgent_old,
                    } => {
                        let summary = VoicemailSummary {
                            messages_waiting,
                            message_account,
                            new_messages,
                            old_messages,
                            urgent_new,
                            urgent_old,
                        };
                        print_mwi_summary(&summary, cli.json);
                        latest = Some(summary);
                        if !cli.watch {
                            break;
                        }
                    }
                    EngineEvent::RegistrationChanged(RegistrationState::Failed {
                        reason, ..
                    }) => {
                        wait_unregister_and_shutdown(engine, cli.verbosity.verbose, 1500);
                        return Err(CliError::runtime(format!(
                            "SIP registration failed: {reason}"
                        )));
                    }
                    _ => {}
                }
            }
        }
    }

    wait_unregister_and_shutdown(
        engine,
        cli.verbosity.verbose,
        if interrupted { 1500 } else { 4000 },
    );

    if interrupted {
        return Err(CliError::Interrupted);
    }
    if latest.is_none() {
        if cli.json {
            println!(
                "{{\"received\":false,\"messages_waiting\":false,\"new_messages\":0,\"old_messages\":0,\"urgent_new\":0,\"urgent_old\":0,\"message_account\":null}}"
            );
        } else if !cli.verbosity.quiet {
            println!(
                "Messages-Waiting: unknown (no MWI NOTIFY received within {} ms)",
                cli.wait_ms
            );
        }
    }
    Ok(())
}

fn run_analyze(cli: AnalyzeCliArgs) -> Result<(), CliError> {
    if cli.verbosity.verbose {
        eprintln!("[bmsip] analyzing WAV file '{}'", cli.wav_path);
    }
    let bytes = std::fs::read(&cli.wav_path)
        .map_err(|e| CliError::runtime(format!("failed to read '{}': {e}", cli.wav_path)))?;
    let wav = WavPcm16::decode(&bytes)
        .map_err(|e| CliError::runtime(format!("invalid WAV '{}': {e}", cli.wav_path)))?;
    let report = analyzer::analyze_wav(&wav, cli.tone_hz);
    println!("{}", report.format_multiline());
    Ok(())
}

struct SelftestCase {
    name: &'static str,
    codec: CodecChoice,
    sample_rate_hz: u32,
    tone_hz: u32,
    amplitude: i16,
}

fn run_selftest(cli: SelftestCliArgs) -> Result<(), CliError> {
    const CASES: [SelftestCase; 7] = [
        SelftestCase {
            name: "PCMU-8k-440Hz",
            codec: CodecChoice::Pcmu,
            sample_rate_hz: 8_000,
            tone_hz: 440,
            amplitude: 12_000,
        },
        SelftestCase {
            name: "PCMA-8k-1000Hz",
            codec: CodecChoice::Pcma,
            sample_rate_hz: 8_000,
            tone_hz: 1_000,
            amplitude: 12_000,
        },
        SelftestCase {
            name: "G722-16k-440Hz",
            codec: CodecChoice::G722,
            sample_rate_hz: 16_000,
            tone_hz: 440,
            amplitude: 12_000,
        },
        SelftestCase {
            name: "G722-16k-3000Hz-WB",
            codec: CodecChoice::G722,
            sample_rate_hz: 16_000,
            tone_hz: 3_000,
            amplitude: 12_000,
        },
        SelftestCase {
            name: "OPUS-48k-440Hz",
            codec: CodecChoice::Opus,
            sample_rate_hz: 48_000,
            tone_hz: 440,
            amplitude: 12_000,
        },
        SelftestCase {
            name: "OPUS-48k-6000Hz-HD",
            codec: CodecChoice::Opus,
            sample_rate_hz: 48_000,
            tone_hz: 6_000,
            amplitude: 12_000,
        },
        SelftestCase {
            name: "OPUS-48k-Quiet",
            codec: CodecChoice::Opus,
            sample_rate_hz: 48_000,
            tone_hz: 440,
            amplitude: 1_200,
        },
    ];

    let target = format!("sip:601@{}", cli.server);
    println!(
        "{:<20} {:<6} {:<7} {:<8} {:<9} {:<9} {:<8} {:<8} {:<7} STATUS",
        "Scenario",
        "Codec",
        "Rate",
        "Latency",
        "RMS dBFS",
        "Freq Hz",
        "SNR dB",
        "Dropouts",
        "Clicks"
    );
    println!("{}", "-".repeat(102));

    let session_verbosity = Verbosity {
        quiet: true,
        verbose: cli.verbosity.verbose,
    };
    let mut failed_cases = 0usize;
    for case in &CASES {
        if is_interrupted() {
            return Err(CliError::Interrupted);
        }
        let tx_wav = WavPcm16::generate_sine_wave(
            case.sample_rate_hz,
            case.tone_hz,
            (cli.duration_ms + 500) as u32,
            case.amplitude,
        );
        let (neg_codec, rx_wav) = execute_outbound_session(
            &cli.server,
            &cli.user,
            &cli.password,
            &target,
            SipTransport::Udp,
            SrtpMode::Disabled,
            TlsConfig::default(),
            cli.duration_ms,
            case.codec,
            4.0,
            false,
            &[],
            DtmfMode::Rfc4733,
            None,
            None,
            tx_wav,
            None,
            None,
            Some(case.tone_hz),
            session_verbosity,
        )?;
        let report = analyzer::analyze_wav(&rx_wav, Some(case.tone_hz));
        let snr = report.snr_db.unwrap_or(0.0);
        let freq_tol = f64::from(case.tone_hz) * 0.10;
        let pass = report.active_frames > 0
            && report.mid_stream_dropouts == 0
            && (report.detected_freq_hz - f64::from(case.tone_hz)).abs() <= freq_tol
            && snr >= 12.0;
        if !pass {
            failed_cases += 1;
        }
        println!(
            "{:<20} {:<6} {:<7} {:>5} ms {:>6.1} dB {:>7.1}   {:>5.1} dB {:>8} {:>7} {}",
            case.name,
            neg_codec,
            report.sample_rate_hz,
            report.initial_latency_ms,
            report.rms_dbfs,
            report.detected_freq_hz,
            snr,
            report.mid_stream_dropouts,
            report.boundary_clicks,
            if pass { "PASS" } else { "FAIL" }
        );
    }

    if failed_cases > 0 {
        return Err(CliError::runtime(format!(
            "{failed_cases} audio selftest scenario(s) failed"
        )));
    }
    Ok(())
}

fn shutdown_pair_engines(eng_1001: SipEngine, eng_1002: SipEngine, verbose: bool, fast: bool) {
    let timeout_ms = if fast { 1200 } else { 3000 };
    for eng in [&eng_1001, &eng_1002] {
        let _ = eng.send_command(EngineCommand::Unregister);
        let unreg_dl = Instant::now() + Duration::from_millis(timeout_ms);
        while Instant::now() < unreg_dl {
            if let Some(ev) = eng.recv_event_timeout(Duration::from_millis(50)) {
                if verbose {
                    log_engine_event(&ev);
                }
                if matches!(
                    ev,
                    EngineEvent::RegistrationChanged(RegistrationState::Unregistered)
                ) {
                    break;
                }
            }
        }
    }
    let _ = eng_1001.shutdown();
    let _ = eng_1002.shutdown();
}

fn execute_two_party_session(
    server: &str,
    codec: CodecChoice,
    duration_ms: u64,
    tone_hz: u32,
    verbose: bool,
) -> Result<(String, Option<DtmfDigit>, WavPcm16), CliError> {
    let registrar_addr = resolve_server_addr(server, SipTransport::Udp)?;
    let server_host = server.split(':').next().unwrap_or(server);
    let registrar_uri =
        SipUri::parse(&format!("sip:{server}")).map_err(|e| CliError::runtime(e.to_string()))?;
    let rate = codec.default_wav_sample_rate_hz();
    let frame_len = (rate / 50) as usize;

    let mut cfg_1001 = UaConfig::new(
        "1001",
        "secret1001",
        server_host,
        registrar_uri.clone(),
        "0.0.0.0",
        0,
    );
    cfg_1001.supported_codecs = codec.supported_codecs();
    let tone = WavPcm16::generate_sine_wave(rate, tone_hz, (duration_ms + 800) as u32, 12_000);
    let (port_1001, _) = WavAudioPort::new(tone, true);
    let eng_1001 = SipEngine::spawn(
        EngineConfig::new(
            cfg_1001,
            registrar_addr,
            IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            0,
        ),
        Box::new(port_1001),
    )
    .map_err(|e| CliError::runtime(e.to_string()))?;

    let mut cfg_1002 = UaConfig::new(
        "1002",
        "secret1002",
        server_host,
        registrar_uri,
        "0.0.0.0",
        0,
    );
    cfg_1002.supported_codecs = codec.supported_codecs();
    let (port_1002, handle_1002) = WavAudioPort::new(WavPcm16::new(rate, vec![0; frame_len]), true);
    let eng_1002 = match SipEngine::spawn(
        EngineConfig::new(
            cfg_1002,
            registrar_addr,
            IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            0,
        ),
        Box::new(port_1002),
    ) {
        Ok(e) => e,
        Err(err) => {
            let _ = eng_1001.shutdown();
            return Err(CliError::runtime(err.to_string()));
        }
    };

    if let Err(err) = register_and_wait(&eng_1001, verbose) {
        shutdown_pair_engines(eng_1001, eng_1002, verbose, true);
        return Err(err);
    }
    if let Err(err) = register_and_wait(&eng_1002, verbose) {
        shutdown_pair_engines(eng_1001, eng_1002, verbose, true);
        return Err(err);
    }

    let target_uri = match SipUri::parse(&format!("sip:1002@{server}")) {
        Ok(u) => u,
        Err(e) => {
            shutdown_pair_engines(eng_1001, eng_1002, verbose, true);
            return Err(CliError::runtime(e.to_string()));
        }
    };
    if let Err(e) = eng_1001.send_command(EngineCommand::Dial { target_uri }) {
        shutdown_pair_engines(eng_1001, eng_1002, verbose, true);
        return Err(CliError::runtime(e.to_string()));
    }

    let mut cid_1001: Option<String> = None;
    let mut cid_1002: Option<String> = None;
    let mut neg_codec: Option<String> = None;
    let mut est_1002 = false;
    let deadline = Instant::now() + Duration::from_secs(12);

    while Instant::now() < deadline && (neg_codec.is_none() || !est_1002) {
        if is_interrupted() {
            if let Some(cid) = cid_1001 {
                let _ = eng_1001.send_command(EngineCommand::Hangup { call_id: cid });
            }
            shutdown_pair_engines(eng_1001, eng_1002, verbose, true);
            return Err(CliError::Interrupted);
        }
        if let Some(ev) = eng_1001.recv_event_timeout(Duration::from_millis(20)) {
            if verbose {
                log_engine_event(&ev);
            }
            match ev {
                EngineEvent::OutboundCallStarted { call_id } => cid_1001 = Some(call_id),
                EngineEvent::CallEstablished { codec, .. } => neg_codec = Some(codec),
                EngineEvent::CallTerminated { reason, .. } => {
                    shutdown_pair_engines(eng_1001, eng_1002, verbose, true);
                    return Err(CliError::runtime(format!(
                        "1001 call failed early: {reason}"
                    )));
                }
                _ => {}
            }
        }
        if let Some(ev) = eng_1002.recv_event_timeout(Duration::from_millis(20)) {
            if verbose {
                log_engine_event(&ev);
            }
            match ev {
                EngineEvent::IncomingCall { call_id, .. } if cid_1002.is_none() => {
                    cid_1002 = Some(call_id.clone());
                    let _ = eng_1002.send_command(EngineCommand::Ring {
                        call_id: call_id.clone(),
                    });
                    let _ = eng_1002.send_command(EngineCommand::Answer { call_id });
                }
                EngineEvent::CallEstablished { .. } => est_1002 = true,
                _ => {}
            }
        }
    }

    let established_codec = match neg_codec {
        Some(c) if est_1002 => c,
        Some(_) => {
            shutdown_pair_engines(eng_1001, eng_1002, verbose, true);
            return Err(CliError::runtime(
                "two-party call setup timed out on callee",
            ));
        }
        None => {
            shutdown_pair_engines(eng_1001, eng_1002, verbose, true);
            return Err(CliError::runtime(
                "two-party call setup timed out on caller",
            ));
        }
    };
    let call_1001 = match cid_1001 {
        Some(c) => c,
        None => {
            shutdown_pair_engines(eng_1001, eng_1002, verbose, true);
            return Err(CliError::runtime("missing caller call_id"));
        }
    };

    let mut received_dtmf: Option<DtmfDigit> = None;
    let mut interrupted = false;
    let warmup_until = Instant::now() + Duration::from_millis(100);
    while Instant::now() < warmup_until {
        if is_interrupted() {
            interrupted = true;
            break;
        }
        if let Some(ev) = eng_1002.recv_event_timeout(Duration::from_millis(20)) {
            if verbose {
                log_engine_event(&ev);
            }
            if let EngineEvent::DtmfReceived { digit, .. } = ev {
                received_dtmf = Some(digit);
            }
        }
    }

    if !interrupted {
        let _ = eng_1001.send_command(EngineCommand::SendDtmf {
            call_id: call_1001.clone(),
            digit: DtmfDigit::D5,
        });

        let talk_until = Instant::now() + Duration::from_millis(duration_ms);
        while Instant::now() < talk_until {
            if is_interrupted() {
                interrupted = true;
                break;
            }
            if let Some(ev) = eng_1002.recv_event_timeout(Duration::from_millis(25)) {
                if verbose {
                    log_engine_event(&ev);
                }
                if let EngineEvent::DtmfReceived { digit, .. } = ev {
                    received_dtmf = Some(digit);
                }
            }
        }
    }

    let _ = eng_1001.send_command(EngineCommand::Hangup { call_id: call_1001 });
    let mut term_1 = false;
    let mut term_2 = false;
    let bye_dl = Instant::now()
        + if interrupted {
            Duration::from_millis(1500)
        } else {
            Duration::from_secs(6)
        };
    while Instant::now() < bye_dl && !(term_1 && term_2) {
        if let Some(ev) = eng_1001.recv_event_timeout(Duration::from_millis(25)) {
            if verbose {
                log_engine_event(&ev);
            }
            if matches!(ev, EngineEvent::CallTerminated { .. }) {
                term_1 = true;
            }
        }
        if let Some(ev) = eng_1002.recv_event_timeout(Duration::from_millis(25)) {
            if verbose {
                log_engine_event(&ev);
            }
            match ev {
                EngineEvent::DtmfReceived { digit, .. } => received_dtmf = Some(digit),
                EngineEvent::CallTerminated { .. } => term_2 = true,
                _ => {}
            }
        }
    }

    shutdown_pair_engines(eng_1001, eng_1002, verbose, interrupted);
    if interrupted {
        return Err(CliError::Interrupted);
    }

    Ok((established_codec, received_dtmf, handle_1002.recorded_wav()))
}

enum InteropKind {
    Echo {
        codec: CodecChoice,
        rate: u32,
        tone_hz: u32,
    },
    TwoParty {
        codec: CodecChoice,
        tone_hz: u32,
    },
}

struct InteropSpec<'a> {
    server_label: &'a str,
    engine_label: &'a str,
    scenario: &'a str,
    server_addr: &'a str,
    kind: InteropKind,
}

fn evaluate_interop_pass(
    report: &analyzer::AudioQualityReport,
    target_hz: u32,
    dtmf: Option<DtmfDigit>,
    expect_dtmf: bool,
) -> bool {
    let freq_ok =
        (report.detected_freq_hz - f64::from(target_hz)).abs() <= f64::from(target_hz) * 0.12;
    let min_snr = if target_hz >= 4_000 { 9.5 } else { 12.0 };
    let snr_ok = report.snr_db.unwrap_or(0.0) >= min_snr;
    let audio_ok = report.active_frames > 0 && report.mid_stream_dropouts == 0 && freq_ok && snr_ok;
    let dtmf_ok = !expect_dtmf || dtmf == Some(DtmfDigit::D5);
    audio_ok && dtmf_ok
}

fn run_interop(cli: InteropCliArgs) -> Result<(), CliError> {
    let specs = [
        InteropSpec {
            server_label: "Asterisk",
            engine_label: "PJSIP",
            scenario: "Echo-PCMU-8k-440Hz",
            server_addr: &cli.asterisk,
            kind: InteropKind::Echo {
                codec: CodecChoice::Pcmu,
                rate: 8_000,
                tone_hz: 440,
            },
        },
        InteropSpec {
            server_label: "Asterisk",
            engine_label: "PJSIP",
            scenario: "Echo-G722-16k-3000Hz",
            server_addr: &cli.asterisk,
            kind: InteropKind::Echo {
                codec: CodecChoice::G722,
                rate: 16_000,
                tone_hz: 3_000,
            },
        },
        InteropSpec {
            server_label: "Asterisk",
            engine_label: "PJSIP",
            scenario: "Echo-OPUS-48k-440Hz",
            server_addr: &cli.asterisk,
            kind: InteropKind::Echo {
                codec: CodecChoice::Opus,
                rate: 48_000,
                tone_hz: 440,
            },
        },
        InteropSpec {
            server_label: "Asterisk",
            engine_label: "PJSIP",
            scenario: "Echo-OPUS-48k-6000Hz",
            server_addr: &cli.asterisk,
            kind: InteropKind::Echo {
                codec: CodecChoice::Opus,
                rate: 48_000,
                tone_hz: 6_000,
            },
        },
        InteropSpec {
            server_label: "Asterisk",
            engine_label: "PJSIP",
            scenario: "Call-1001->1002-DTMF",
            server_addr: &cli.asterisk,
            kind: InteropKind::TwoParty {
                codec: CodecChoice::Opus,
                tone_hz: 440,
            },
        },
        InteropSpec {
            server_label: "FreeSWITCH",
            engine_label: "Sofia-SIP",
            scenario: "Echo-PCMU-8k-440Hz",
            server_addr: &cli.freeswitch,
            kind: InteropKind::Echo {
                codec: CodecChoice::Pcmu,
                rate: 8_000,
                tone_hz: 440,
            },
        },
        InteropSpec {
            server_label: "FreeSWITCH",
            engine_label: "Sofia-SIP",
            scenario: "Echo-G722-16k-3000Hz",
            server_addr: &cli.freeswitch,
            kind: InteropKind::Echo {
                codec: CodecChoice::G722,
                rate: 16_000,
                tone_hz: 3_000,
            },
        },
        InteropSpec {
            server_label: "FreeSWITCH",
            engine_label: "Sofia-SIP",
            scenario: "Echo-OPUS-48k-440Hz",
            server_addr: &cli.freeswitch,
            kind: InteropKind::Echo {
                codec: CodecChoice::Opus,
                rate: 48_000,
                tone_hz: 440,
            },
        },
        InteropSpec {
            server_label: "FreeSWITCH",
            engine_label: "Sofia-SIP",
            scenario: "Echo-OPUS-48k-6000Hz",
            server_addr: &cli.freeswitch,
            kind: InteropKind::Echo {
                codec: CodecChoice::Opus,
                rate: 48_000,
                tone_hz: 6_000,
            },
        },
        InteropSpec {
            server_label: "FreeSWITCH",
            engine_label: "Sofia-SIP",
            scenario: "Call-1001->1002-DTMF",
            server_addr: &cli.freeswitch,
            kind: InteropKind::TwoParty {
                codec: CodecChoice::Opus,
                tone_hz: 440,
            },
        },
        InteropSpec {
            server_label: "Kamailio",
            engine_label: "SIP-Proxy",
            scenario: "Proxy-G722-1001->1002",
            server_addr: &cli.kamailio,
            kind: InteropKind::TwoParty {
                codec: CodecChoice::G722,
                tone_hz: 440,
            },
        },
        InteropSpec {
            server_label: "Kamailio",
            engine_label: "SIP-Proxy",
            scenario: "Proxy-P2P-1001->1002",
            server_addr: &cli.kamailio,
            kind: InteropKind::TwoParty {
                codec: CodecChoice::Opus,
                tone_hz: 440,
            },
        },
    ];

    println!(
        "{:<11} {:<10} {:<21} {:<6} {:<6} {:<9} {:<8} {:<8} {:<5} STATUS",
        "Server", "Engine", "Scenario", "Codec", "Rate", "RMS dBFS", "Freq Hz", "SNR dB", "DTMF"
    );
    println!("{}", "-".repeat(100));

    let session_verbosity = Verbosity {
        quiet: true,
        verbose: cli.verbosity.verbose,
    };
    let mut failed = 0usize;
    for spec in &specs {
        if is_interrupted() {
            return Err(CliError::Interrupted);
        }
        let (neg_codec, rx_wav, tone_hz, dtmf, expect_dtmf) = match spec.kind {
            InteropKind::Echo {
                codec,
                rate,
                tone_hz,
            } => {
                let target = format!("sip:601@{}", spec.server_addr);
                let tx_wav = WavPcm16::generate_sine_wave(
                    rate,
                    tone_hz,
                    (cli.duration_ms + 500) as u32,
                    12_000,
                );
                let (c, wav) = execute_outbound_session(
                    spec.server_addr,
                    "1001",
                    "secret1001",
                    &target,
                    SipTransport::Udp,
                    SrtpMode::Disabled,
                    TlsConfig::default(),
                    cli.duration_ms,
                    codec,
                    4.0,
                    false,
                    &[],
                    DtmfMode::Rfc4733,
                    None,
                    None,
                    tx_wav,
                    None,
                    None,
                    Some(tone_hz),
                    session_verbosity,
                )?;
                (c, wav, tone_hz, None, false)
            }
            InteropKind::TwoParty { codec, tone_hz } => {
                let (c, d, wav) = execute_two_party_session(
                    spec.server_addr,
                    codec,
                    cli.duration_ms,
                    tone_hz,
                    cli.verbosity.verbose,
                )?;
                (c, wav, tone_hz, d, true)
            }
        };

        let report = analyzer::analyze_wav(&rx_wav, Some(tone_hz));
        let snr = report.snr_db.unwrap_or(0.0);
        let pass = evaluate_interop_pass(&report, tone_hz, dtmf, expect_dtmf);
        if !pass {
            failed += 1;
        }
        let dtmf_str = if !expect_dtmf {
            "-".to_string()
        } else {
            dtmf.map_or_else(|| "none".to_string(), |d| d.to_char().to_string())
        };
        println!(
            "{:<11} {:<10} {:<21} {:<6} {:<6} {:>6.1} dB {:>7.1}  {:>5.1} dB {:<5} {}",
            spec.server_label,
            spec.engine_label,
            spec.scenario,
            neg_codec,
            report.sample_rate_hz,
            report.rms_dbfs,
            report.detected_freq_hz,
            snr,
            dtmf_str,
            if pass { "PASS" } else { "FAIL" }
        );
    }

    if failed > 0 {
        return Err(CliError::runtime(format!(
            "{failed} interop scenario(s) failed"
        )));
    }
    Ok(())
}

fn run_message(cli: MessageCliArgs) -> Result<(), CliError> {
    let tls_config = build_tls_config(
        cli.tls_ca.as_deref(),
        cli.tls_server_name.as_deref(),
        cli.tls_insecure,
    )?;
    let registrar_addr = resolve_server_addr(&cli.server, cli.transport)?;
    let server_host = cli.server.split(':').next().unwrap_or(&cli.server);
    let domain = cli.domain.as_deref().unwrap_or(server_host);
    let registrar_uri = SipUri::parse(&format!("sip:{}", cli.server))
        .map_err(|e| CliError::runtime(e.to_string()))?;
    let target_uri = if cli.target.to_ascii_lowercase().starts_with("sip:")
        || cli.target.to_ascii_lowercase().starts_with("sips:")
    {
        SipUri::parse(&cli.target).map_err(|e| {
            CliError::usage(
                Some("message"),
                format!("invalid --target '{}': {e}", cli.target),
            )
        })?
    } else if cli.target.contains('@') {
        SipUri::parse(&format!("sip:{}", cli.target)).map_err(|e| {
            CliError::usage(
                Some("message"),
                format!("invalid --target '{}': {e}", cli.target),
            )
        })?
    } else {
        SipUri::new(domain).with_user(cli.target.clone())
    };

    let ua_cfg = UaConfig::new(cli.user, cli.password, domain, registrar_uri, "0.0.0.0", 0)
        .with_transport(cli.transport)
        .with_messaging(true);
    let eng_cfg = EngineConfig::new(ua_cfg, registrar_addr, IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0)
        .with_tls_config(tls_config);
    let engine = SipEngine::spawn(eng_cfg, Box::new(NullAudioPort::default()))
        .map_err(|e| CliError::runtime(e.to_string()))?;

    if let Err(err) = register_and_wait(&engine, cli.verbosity.verbose) {
        wait_unregister_and_shutdown(engine, cli.verbosity.verbose, 1500);
        return Err(err);
    }

    let msg_id = "cli-msg-1".to_string();
    if let Err(err) = engine.send_command(EngineCommand::SendMessage {
        message_id: msg_id.clone(),
        target_uri,
        body: cli.text,
        content_type: None,
    }) {
        wait_unregister_and_shutdown(engine, cli.verbosity.verbose, 1500);
        return Err(CliError::runtime(err.to_string()));
    }

    let mut delivery_result: Option<(MessageDeliveryStatus, Option<u16>, String)> = None;
    let send_deadline = Instant::now() + Duration::from_secs(35);
    while Instant::now() < send_deadline {
        if is_interrupted() {
            wait_unregister_and_shutdown(engine, cli.verbosity.verbose, 1500);
            return Err(CliError::Interrupted);
        }
        if let Some(ev) = engine.recv_event_timeout(Duration::from_millis(50)) {
            if cli.verbosity.verbose {
                log_engine_event(&ev);
            }
            match ev {
                EngineEvent::MessageStatus {
                    message_id,
                    status,
                    status_code,
                    reason,
                } if message_id == msg_id => {
                    delivery_result = Some((status, status_code, reason));
                    break;
                }
                EngineEvent::MessageReceived { from, body, .. } => {
                    println!("REPLY from {from}: {body}");
                }
                _ => {}
            }
        }
    }

    if cli.wait_reply_secs > 0
        && delivery_result
            .as_ref()
            .is_some_and(|(s, _, _)| *s != MessageDeliveryStatus::Failed)
    {
        let reply_deadline = Instant::now() + Duration::from_secs(cli.wait_reply_secs);
        while Instant::now() < reply_deadline {
            if is_interrupted() {
                wait_unregister_and_shutdown(engine, cli.verbosity.verbose, 1500);
                return Err(CliError::Interrupted);
            }
            if let Some(ev) = engine.recv_event_timeout(Duration::from_millis(50)) {
                if cli.verbosity.verbose {
                    log_engine_event(&ev);
                }
                if let EngineEvent::MessageReceived { from, body, .. } = ev {
                    println!("REPLY from {from}: {body}");
                }
            }
        }
    }

    wait_unregister_and_shutdown(engine, cli.verbosity.verbose, 1500);

    match delivery_result {
        Some((MessageDeliveryStatus::Delivered, code, reason)) => {
            if !cli.verbosity.quiet {
                println!("Delivered (SIP {} {reason})", code.unwrap_or(200));
            }
            Ok(())
        }
        Some((MessageDeliveryStatus::Accepted, code, reason)) => {
            if !cli.verbosity.quiet {
                println!("Accepted (SIP {} {reason})", code.unwrap_or(202));
            }
            Ok(())
        }
        Some((MessageDeliveryStatus::Failed, code, reason)) => Err(CliError::runtime(format!(
            "SIP MESSAGE failed (code={code:?}): {reason}"
        ))),
        None => Err(CliError::runtime("SIP MESSAGE status timed out")),
    }
}

fn command_verbose(cmd: &CliCommand) -> bool {
    match cmd {
        CliCommand::Call(c) => c.verbosity.verbose,
        CliCommand::Listen(c) => c.verbosity.verbose,
        CliCommand::Mwi(c) => c.verbosity.verbose,
        CliCommand::Message(c) => c.verbosity.verbose,
        CliCommand::Analyze(c) => c.verbosity.verbose,
        CliCommand::Selftest(c) => c.verbosity.verbose,
        CliCommand::Interop(c) => c.verbosity.verbose,
    }
}

fn main() -> ExitCode {
    let raw_args: Vec<String> = std::env::args().skip(1).collect();
    let env_password = std::env::var("BMSIP_PASSWORD").ok();

    let invocation = match parse_cli_invocation(&raw_args, env_password.as_deref()) {
        Ok(inv) => inv,
        Err(CliError::Usage {
            subcommand,
            message,
        }) => {
            eprintln!("error: {message}");
            if let Some(sub) = subcommand {
                eprintln!("Try 'bmsip-cli {sub} --help' for more information.");
            } else {
                eprintln!("Try 'bmsip-cli --help' for more information.");
            }
            return ExitCode::from(2);
        }
        Err(CliError::Runtime(err)) => {
            eprintln!("error: {err}");
            return ExitCode::FAILURE;
        }
        Err(CliError::Interrupted) => return ExitCode::from(130),
    };

    match invocation {
        CliInvocation::Print(text) => {
            println!("{text}");
            ExitCode::SUCCESS
        }
        CliInvocation::Version => {
            println!("bmsip-cli {}", env!("CARGO_PKG_VERSION"));
            ExitCode::SUCCESS
        }
        CliInvocation::Run(cmd) => {
            let signal_err = ctrlc::set_handler(|| INTERRUPTED.store(true, Ordering::SeqCst)).err();
            if let (true, Some(e)) = (command_verbose(&cmd), signal_err) {
                eprintln!("[bmsip] warning: failed to install signal handler: {e}");
            }

            let res = match *cmd {
                CliCommand::Call(c) => run_call(c),
                CliCommand::Listen(c) => run_listen(c),
                CliCommand::Mwi(c) => run_mwi(c),
                CliCommand::Message(c) => run_message(c),
                CliCommand::Analyze(c) => run_analyze(c),
                CliCommand::Selftest(c) => run_selftest(c),
                CliCommand::Interop(c) => run_interop(c),
            };

            match res {
                Ok(()) => ExitCode::SUCCESS,
                Err(CliError::Usage {
                    subcommand,
                    message,
                }) => {
                    eprintln!("error: {message}");
                    if let Some(sub) = subcommand {
                        eprintln!("Try 'bmsip-cli {sub} --help' for more information.");
                    } else {
                        eprintln!("Try 'bmsip-cli --help' for more information.");
                    }
                    ExitCode::from(2)
                }
                Err(CliError::Runtime(err)) => {
                    eprintln!("error: {err}");
                    ExitCode::FAILURE
                }
                Err(CliError::Interrupted) => {
                    eprintln!("Interrupted by signal, exiting.");
                    ExitCode::from(130)
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn vec_str(items: &[&str]) -> Vec<String> {
        items.iter().map(|s| (*s).to_string()).collect()
    }

    #[test]
    fn parses_call_args_including_live_audio_codec_and_gain() {
        let args = vec_str(&[
            "--server",
            "asterisk:5060",
            "--user",
            "1001",
            "--password",
            "secret1001",
            "--target",
            "sip:601@asterisk:5060",
            "--duration-ms",
            "500",
            "--codec",
            "pcmu",
            "--mic-gain",
            "2.5",
            "--live-audio",
            "--hold-ms",
            "250",
            "--dtmf-mode",
            "info",
            "--transfer",
            "sip:1002@asterisk:5060",
            "--transport",
            "tls",
            "--srtp",
            "sdes",
            "--tls-ca",
            "/etc/ssl/ca.pem",
            "--tls-server-name",
            "asterisk",
            "--tls-insecure",
        ]);
        let ParseOutcome::Run(parsed) = parse_call_args(&args, Verbosity::default(), None).unwrap()
        else {
            panic!("expected Run");
        };
        assert_eq!(parsed.server, "asterisk:5060");
        assert_eq!(parsed.user, "1001");
        assert_eq!(parsed.transport, SipTransport::Tls);
        assert_eq!(parsed.srtp_mode, SrtpMode::SdesRequired);
        assert_eq!(parsed.tls_ca.as_deref(), Some("/etc/ssl/ca.pem"));
        assert_eq!(parsed.tls_server_name.as_deref(), Some("asterisk"));
        assert!(parsed.tls_insecure);
        assert_eq!(parsed.duration_ms, 500);
        assert_eq!(parsed.codec, CodecChoice::Pcmu);
        assert_eq!(CodecChoice::parse("g722").unwrap(), CodecChoice::G722);
        assert_eq!(CodecChoice::G722.default_wav_sample_rate_hz(), 16_000);
        assert_eq!(parsed.mic_gain, 2.5);
        assert!(parsed.live_audio);
        assert_eq!(parsed.dtmf_mode, DtmfMode::Info);
        assert_eq!(parsed.hold_ms, Some(250));
        assert_eq!(parsed.transfer.as_deref(), Some("sip:1002@asterisk:5060"));
    }

    #[test]
    fn parses_listen_args() {
        let args = vec_str(&[
            "--server",
            "asterisk:5060",
            "--user",
            "1002",
            "--password",
            "secret1002",
            "--live-audio",
            "--mwi",
            "auto",
            "--wav-out",
            "/tmp/rx.wav",
        ]);
        let ParseOutcome::Run(parsed) =
            parse_listen_args(&args, Verbosity::default(), None).unwrap()
        else {
            panic!("expected Run");
        };
        assert_eq!(parsed.user, "1002");
        assert_eq!(parsed.duration_ms, 10_000);
        assert_eq!(parsed.codec, CodecChoice::Opus);
        assert_eq!(parsed.mic_gain, 4.0);
        assert!(parsed.live_audio);
        assert_eq!(parsed.mwi_mode, MwiMode::Auto);
        assert_eq!(parsed.wav_out.as_deref(), Some("/tmp/rx.wav"));
    }

    #[test]
    fn parses_analyze_and_selftest_args() {
        let ParseOutcome::Run(a) = parse_analyze_args(
            &vec_str(&["--wav", "/tmp/rx.wav", "--tone-hz", "440"]),
            Verbosity::default(),
        )
        .unwrap() else {
            panic!("expected Run");
        };
        assert_eq!(a.wav_path, "/tmp/rx.wav");
        assert_eq!(a.tone_hz, Some(440));

        let ParseOutcome::Run(s) = parse_selftest_args(
            &vec_str(&[
                "--server",
                "asterisk:5060",
                "--user",
                "1001",
                "--password",
                "secret1001",
                "--duration-ms",
                "600",
            ]),
            Verbosity::default(),
            None,
        )
        .unwrap() else {
            panic!("expected Run");
        };
        assert_eq!(s.server, "asterisk:5060");
        assert_eq!(s.duration_ms, 600);

        let ParseOutcome::Run(interop) = parse_interop_args(
            &vec_str(&["--freeswitch", "fs.local:5060", "--duration-ms", "450"]),
            Verbosity::default(),
        )
        .unwrap() else {
            panic!("expected Run");
        };
        assert_eq!(interop.asterisk, "asterisk:5060");
        assert_eq!(interop.freeswitch, "fs.local:5060");
        assert_eq!(interop.kamailio, "kamailio:5060");
        assert_eq!(interop.duration_ms, 450);
    }

    #[test]
    fn supports_gnu_equals_short_flags_and_env_password() {
        let inv = parse_cli_invocation(
            &vec_str(&[
                "-v",
                "call",
                "--server=asterisk:5061",
                "-u1001",
                "--target=sip:601@asterisk:5061;transport=tls",
                "-c",
                "g722",
                "-d",
                "750",
            ]),
            Some("env-secret"),
        )
        .unwrap();

        let CliInvocation::Run(cmd) = inv else {
            panic!("expected Run(Call)");
        };
        let CliCommand::Call(call) = *cmd else {
            panic!("expected Call");
        };
        assert_eq!(call.server, "asterisk:5061");
        assert_eq!(call.user, "1001");
        assert_eq!(call.password, "env-secret");
        assert_eq!(call.target, "sip:601@asterisk:5061;transport=tls");
        assert_eq!(call.codec, CodecChoice::G722);
        assert_eq!(call.duration_ms, 750);
        assert!(call.verbosity.verbose);
        assert!(!call.verbosity.quiet);
    }

    #[test]
    fn supports_subcommand_help_and_version_and_usage_errors() {
        assert_eq!(
            parse_cli_invocation(&vec_str(&["--version"]), None).unwrap(),
            CliInvocation::Version
        );
        assert_eq!(
            parse_cli_invocation(&vec_str(&["call", "--help"]), None).unwrap(),
            CliInvocation::Print(USAGE_CALL)
        );
        assert_eq!(
            parse_cli_invocation(&vec_str(&["listen", "-h"]), None).unwrap(),
            CliInvocation::Print(USAGE_LISTEN)
        );
        assert_eq!(
            parse_cli_invocation(&vec_str(&["mwi", "--help"]), None).unwrap(),
            CliInvocation::Print(USAGE_MWI)
        );
        assert_eq!(
            parse_cli_invocation(&vec_str(&["analyze", "-h"]), None).unwrap(),
            CliInvocation::Print(USAGE_ANALYZE)
        );
        assert_eq!(
            parse_cli_invocation(&vec_str(&["selftest", "--help"]), None).unwrap(),
            CliInvocation::Print(USAGE_SELFTEST)
        );
        assert_eq!(
            parse_cli_invocation(&vec_str(&["interop", "-h"]), None).unwrap(),
            CliInvocation::Print(USAGE_INTEROP)
        );
        assert_eq!(
            parse_cli_invocation(&vec_str(&["help", "mwi"]), None).unwrap(),
            CliInvocation::Print(USAGE_MWI)
        );

        let err = parse_cli_invocation(&vec_str(&["call", "--unknown"]), None).unwrap_err();
        assert_eq!(
            err,
            CliError::Usage {
                subcommand: Some("call"),
                message: "unknown argument '--unknown'".to_string(),
            }
        );

        let missing_pw = parse_cli_invocation(
            &vec_str(&["call", "-s", "pbx", "-u", "1001", "-t", "sip:601@pbx"]),
            None,
        )
        .unwrap_err();
        assert_eq!(
            missing_pw,
            CliError::Usage {
                subcommand: Some("call"),
                message: "missing --password (or set BMSIP_PASSWORD)".to_string(),
            }
        );
    }

    #[test]
    fn parses_mwi_args_defaults_and_overrides() {
        let ParseOutcome::Run(defaults) = parse_mwi_args(
            &vec_str(&["-s", "asterisk:5060", "-u", "1001"]),
            Verbosity::default(),
            Some("secret1001"),
        )
        .unwrap() else {
            panic!("expected Run");
        };
        assert_eq!(defaults.mwi_mode, MwiMode::Auto);
        assert_eq!(defaults.wait_ms, 3000);
        assert!(!defaults.watch);
        assert!(!defaults.json);
        assert_eq!(defaults.password, "secret1001");

        let expanded = expand_gnu_args(&vec_str(&[
            "--server=asterisk:5060",
            "--user=1002",
            "--password=secret1002",
            "--mode=solicited",
            "--mwi-target=sip:*97@asterisk",
            "--wait-ms=5000",
            "--watch",
            "--json",
            "-q",
        ]));
        let ParseOutcome::Run(custom) =
            parse_mwi_args(&expanded, Verbosity::default(), None).unwrap()
        else {
            panic!("expected Run");
        };
        assert_eq!(custom.mwi_mode, MwiMode::Solicited);
        assert_eq!(custom.mwi_target.as_deref(), Some("sip:*97@asterisk"));
        assert_eq!(custom.wait_ms, 5000);
        assert!(custom.watch);
        assert!(custom.json);
        assert!(custom.verbosity.quiet);
    }

    #[test]
    fn parses_message_subcommand_args() {
        let inv = parse_cli_invocation(
            &vec_str(&[
                "message",
                "-s",
                "asterisk:5060",
                "-u",
                "1001",
                "-p",
                "secret1001",
                "--target",
                "1002",
                "--text",
                "Код: 4821",
                "--wait-reply-secs",
                "2",
            ]),
            None,
        )
        .unwrap();
        let CliInvocation::Run(cmd) = inv else {
            panic!("expected Run invocation");
        };
        let CliCommand::Message(args) = *cmd else {
            panic!("expected CliCommand::Message");
        };
        assert_eq!(args.server, "asterisk:5060");
        assert_eq!(args.user, "1001");
        assert_eq!(args.password, "secret1001");
        assert_eq!(args.target, "1002");
        assert_eq!(args.text, "Код: 4821");
        assert_eq!(args.wait_reply_secs, 2);
    }
}
