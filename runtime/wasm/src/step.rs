//! Form and size checks for what an agent built for interface 0.2 returns.
//! They know nothing about grants. The daemon repeats them and then decides.
//!
//! The worker doesn't run 0.2 yet. Reading a whole step copies it, and many
//! entries can point at the same guest memory. So the worker must first check
//! every count and size on borrowed views, as output.rs does for 0.1.
use crate::bindings_v2::exports::moltbunker::runtime::handler::{
    Action, Ask, Command, Header, Method, Step,
};

pub const MAX_STEPS: u32 = 24;
pub const MAX_ASKS: usize = 16;
pub const MAX_ACTIONS: usize = 64;
pub const MAX_STEP_BYTES: usize = 7 << 20;
pub const MAX_MEMO_BYTES: usize = 1 << 20;
pub const MAX_REPLY_BYTES: usize = 2 << 20;
pub const MAX_VALUE_BYTES: usize = 1 << 20;
pub const MAX_PART_BYTES: usize = 2 << 20;
pub const MAX_FILE_PARTS: usize = 50;
pub const MAX_READ_BYTES: u32 = 2 << 20;
pub const MAX_LIST_ENTRIES: u32 = 100;
pub const MAX_NAME_BYTES: usize = 256;
pub const MAX_PATH_BYTES: usize = 2048;
pub const MAX_HEADERS: usize = 32;
pub const MAX_HEADER_BYTES: usize = 8 << 10;
pub const MAX_WEB_BODY_BYTES: usize = 1 << 20;
pub const MAX_TURNS: usize = 64;
pub const MAX_OUTPUT_TOKENS: u32 = 32_768;
pub const MAX_PAYLOAD_BYTES: usize = 1 << 20;
pub const MAX_TIMERS: u32 = 16;
pub const MIN_TIMER_SECONDS: u32 = 60;
pub const MAX_TIMER_SECONDS: u32 = 30 * 24 * 60 * 60;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refusal {
    Malformed,
    Limit,
}

/// Accept the form of a step or refuse all of it.
pub fn check(step: &Step) -> Result<(), Refusal> {
    let mut c = Checker {
        left: MAX_STEP_BYTES,
        first: Ok(()),
    };
    match step {
        Step::Pause(pause) => {
            c.must(!pause.asks.is_empty());
            c.at_most(pause.asks.len(), MAX_ASKS);
            c.bytes(pause.memo.len(), MAX_MEMO_BYTES);
            pause.asks.iter().for_each(|ask| c.ask(ask));
        }
        Step::Done(decision) => {
            c.at_most(decision.actions.len(), MAX_ACTIONS);
            if let Some(reply) = &decision.reply {
                c.bytes(reply.payload.len(), MAX_REPLY_BYTES);
                if let Some(web) = &reply.web {
                    c.must((200..=599).contains(&web.status));
                    c.headers(&web.headers, REPLY_ONLY);
                }
            }
            decision.actions.iter().for_each(|action| c.action(action));
        }
    }
    c.first
}

/// Keeps the first problem it finds and the bytes left in the step.
struct Checker {
    left: usize,
    first: Result<(), Refusal>,
}

// The daemon or the gateway sets these. An agent can't.
const EVERYWHERE: &[&str] = &[
    "connection",
    "content-length",
    "host",
    "keep-alive",
    "te",
    "trailer",
    "transfer-encoding",
    "upgrade",
];
const REQUEST_ONLY: &[&str] = &[
    "authorization",
    "cookie",
    "expect",
    "forwarded",
    "origin",
    "referer",
    "via",
    // Some servers let these replace the method or path we checked.
    "x-http-method",
    "x-http-method-override",
    "x-method-override",
    "x-original-uri",
    "x-original-url",
    "x-rewrite-url",
];
const REPLY_ONLY: &[&str] = &[
    "alt-svc",
    "public-key-pins",
    "server",
    "strict-transport-security",
];
const RESERVED: &[&str] = &["proxy-", "x-forwarded-", "x-bunker-"];

impl Checker {
    fn must(&mut self, ok: bool) {
        if !ok {
            self.first = self.first.and(Err(Refusal::Malformed));
        }
    }

    fn at_most<T: PartialOrd>(&mut self, value: T, limit: T) {
        if value > limit {
            self.first = self.first.and(Err(Refusal::Limit));
        }
    }

    fn bytes(&mut self, size: usize, limit: usize) {
        self.at_most(size, limit);
        self.at_most(size, self.left);
        self.left = self.left.saturating_sub(size);
    }

    fn ask(&mut self, ask: &Ask) {
        match ask {
            Ask::GetValue(key) => self.name(key),
            Ask::ListValues(l) | Ask::ListFiles(l) => {
                self.prefix(&l.prefix);
                if !l.after.is_empty() {
                    self.name(&l.after);
                }
                self.must(l.limit > 0);
                self.at_most(l.limit, MAX_LIST_ENTRIES);
            }
            Ask::ReadFile(r) => {
                self.name(&r.name);
                self.must(r.length > 0 && r.offset.checked_add(r.length.into()).is_some());
                self.at_most(r.length, MAX_READ_BYTES);
            }
            Ask::StagePart(part) => {
                self.must(!part.is_empty());
                self.bytes(part.len(), MAX_PART_BYTES);
            }
            Ask::Fetch(r) => {
                self.binding(&r.site);
                self.path(&r.path);
                self.headers(&r.headers, REQUEST_ONLY);
                self.must(r.body.is_empty() || !matches!(r.method, Method::Get | Method::Head));
                self.bytes(r.body.len(), MAX_WEB_BODY_BYTES);
                self.must(r.max_bytes > 0);
                self.at_most(r.max_bytes, MAX_READ_BYTES);
            }
            Ask::Infer(r) => {
                self.binding(&r.model);
                self.must(!r.turns.is_empty() && r.max_output_tokens > 0);
                self.at_most(r.turns.len(), MAX_TURNS);
                self.at_most(r.max_output_tokens, MAX_OUTPUT_TOKENS);
                for turn in &r.turns {
                    self.bytes(turn.text.len(), MAX_STEP_BYTES);
                }
            }
        }
    }

    fn action(&mut self, action: &Action) {
        match action {
            Action::PutValue(v) => {
                self.name(&v.key);
                self.bytes(v.data.len(), MAX_VALUE_BYTES);
            }
            Action::DeleteValue(name) | Action::DeleteFile(name) => self.name(name),
            Action::PutFile(f) => {
                self.name(&f.name);
                self.must(media_type(&f.media_type) && !f.parts.is_empty());
                self.bytes(f.media_type.len(), MAX_NAME_BYTES);
                self.at_most(f.parts.len(), MAX_FILE_PARTS);
                f.parts.iter().for_each(|part| self.name(part));
            }
            Action::SetTimer(t) => {
                self.binding(&t.name);
                self.seconds(t.delay_seconds);
                if let Some(repeat) = t.repeat_seconds {
                    self.seconds(repeat);
                }
                self.bytes(t.payload.len(), MAX_PAYLOAD_BYTES);
            }
            Action::CancelTimer(name) => self.binding(name),
            Action::Send(c)
            | Action::Tool(c)
            | Action::Build(c)
            | Action::ProposeRelease(c)
            | Action::StartService(c) => self.command(c),
        }
    }

    fn command(&mut self, command: &Command) {
        self.binding(&command.binding);
        self.bytes(command.payload.len(), MAX_PAYLOAD_BYTES);
    }

    fn seconds(&mut self, value: u32) {
        self.must(value >= MIN_TIMER_SECONDS);
        self.at_most(value, MAX_TIMER_SECONDS);
    }

    /// A key or a file name: letters, numbers and . _ : - in parts divided by
    /// single slashes. No part may be "." or "..".
    fn name(&mut self, name: &str) {
        self.characters(name);
        self.must(name.split('/').all(whole_part));
    }

    /// The start of a name. Only its last part may be unfinished.
    fn prefix(&mut self, prefix: &str) {
        self.characters(prefix);
        self.must(
            prefix
                .rsplit_once('/')
                .is_none_or(|(parents, _)| parents.split('/').all(whole_part)),
        );
    }

    fn characters(&mut self, name: &str) {
        self.bytes(name.len(), MAX_NAME_BYTES);
        self.must(
            name.bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"._:-/".contains(&b)),
        );
    }

    /// A short name that the owner chose: a-z, 0-9 and dashes.
    fn binding(&mut self, name: &str) {
        self.bytes(name.len(), MAX_NAME_BYTES);
        self.must(
            name.len() <= 63
                && name.starts_with(|c: char| c.is_ascii_lowercase())
                && name.bytes().all(lower_or_dash),
        );
    }

    /// Refuse anything that another program could read as a different path:
    /// dot segments, double slashes, and encoded forms of . / \ % ; or zero.
    fn path(&mut self, whole: &str) {
        self.bytes(whole.len(), MAX_PATH_BYTES);
        self.must(
            whole.starts_with('/')
                && whole
                    .bytes()
                    .all(|b| b.is_ascii_graphic() && b != b'#' && b != b'\\'),
        );
        let path = whole.split('?').next().unwrap_or_default();
        let lower = path.to_ascii_lowercase();
        self.must(
            !["//", "%2e", "%2f", "%5c", "%25", "%3b", "%00", "%c0", "%c1"]
                .iter()
                .any(|bad| lower.contains(bad)),
        );
        // Refuse %u002e and other forms that only some servers decode.
        self.must(path.split('%').skip(1).all(|rest| {
            let code = rest.as_bytes();
            code.len() >= 2 && code[..2].iter().all(u8::is_ascii_hexdigit)
        }));
        // Some servers drop what follows a semicolon.
        self.must(
            path.split('/')
                .all(|p| !matches!(p.split(';').next(), Some("." | ".."))),
        );
    }

    fn headers(&mut self, headers: &[Header], also: &[&str]) {
        self.at_most(headers.len(), MAX_HEADERS);
        let mut size = 0;
        for Header { name, value } in headers {
            size += name.len() + value.len();
            self.must(
                !name.is_empty()
                    && name.bytes().all(lower_or_dash)
                    && !EVERYWHERE.contains(&name.as_str())
                    && !also.contains(&name.as_str())
                    && !RESERVED.iter().any(|prefix| name.starts_with(prefix))
                    && value.bytes().all(|b| b == b' ' || b.is_ascii_graphic()),
            );
        }
        self.bytes(size, MAX_HEADER_BYTES);
    }
}

fn whole_part(part: &str) -> bool {
    !matches!(part, "" | "." | "..")
}

fn lower_or_dash(b: u8) -> bool {
    b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-'
}

/// type/subtype with an optional "; charset=utf-8".
fn media_type(value: &str) -> bool {
    let value = value.strip_suffix("; charset=utf-8").unwrap_or(value);
    let valid = |part: &str| {
        !part.is_empty()
            && part
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"+.-".contains(&b))
    };
    value
        .split_once('/')
        .is_some_and(|(kind, sub)| valid(kind) && valid(sub))
}
