//! Reads the same cases as the Go daemon. Only form and size are checked here.
use bunker_wasm::{
    bindings_v2::exports::moltbunker::runtime::handler::*,
    step::{self, Refusal},
};
use serde_json::Value;

const FILE: &str = include_str!("../../../tests/fixtures/agent-steps.json");

// None means the typed interface can't express the case at all. Wasmtime
// refuses such a value while reading it, so it counts as malformed.
fn text(v: &Value) -> Option<String> {
    let mut out = String::new();
    let mut rest = v.as_str()?;
    while let Some((before, after)) = rest.split_once("{a*") {
        let (count, tail) = after.split_once('}')?;
        out += before;
        out += &"a".repeat(count.parse().ok()?);
        rest = tail;
    }
    Some(out + rest)
}

fn zeros(v: &Value) -> Option<Vec<u8>> {
    Some(vec![0; usize::try_from(v.as_u64()?).ok()?])
}

fn number(v: &Value) -> Option<u32> {
    v.as_u64()?.try_into().ok()
}

fn pairs(v: &Value) -> Option<Vec<(String, String)>> {
    v.as_array()?
        .iter()
        .map(|p| Some((text(&p[0])?, text(&p[1])?)))
        .collect()
}

fn headers(v: &Value) -> Option<Vec<Header>> {
    let named = |(name, value)| Header { name, value };
    Some(pairs(v)?.into_iter().map(named).collect())
}

fn listing(v: &Value) -> Option<Listing> {
    Some(Listing {
        prefix: text(&v["prefix"])?,
        after: text(&v["after"])?,
        limit: number(&v["limit"])?,
    })
}

fn readers(v: &Value) -> Option<Readers> {
    match v.as_str()? {
        "owner" => Some(Readers::Owner),
        "anyone" => Some(Readers::Anyone),
        _ => None,
    }
}

/// The single kind in an entry, its value, and how often the entry repeats.
fn entry(v: &Value) -> Option<(&str, &Value, usize)> {
    let map = v.as_object()?;
    let times = map.get("times").map_or(Some(1), Value::as_u64)?;
    let mut kinds = map.iter().filter(|(key, _)| *key != "times");
    let (kind, value) = kinds.next()?;
    kinds
        .next()
        .is_none()
        .then_some((kind, value, times as usize))
}

fn ask(kind: &str, v: &Value) -> Option<Ask> {
    Some(match kind {
        "get-value" => Ask::GetValue(text(v)?),
        "list-values" => Ask::ListValues(listing(v)?),
        "list-files" => Ask::ListFiles(listing(v)?),
        "read-file" => Ask::ReadFile(FileRange {
            name: text(&v["name"])?,
            offset: v["offset"].as_u64()?,
            length: number(&v["length"])?,
        }),
        "stage-part" => Ask::StagePart(zeros(v)?),
        "fetch" => Ask::Fetch(WebRequest {
            site: text(&v["site"])?,
            method: match v["method"].as_str()? {
                "get" => Method::Get,
                "head" => Method::Head,
                "post" => Method::Post,
                "put" => Method::Put,
                "patch" => Method::Patch,
                "delete" => Method::Delete,
                _ => return None,
            },
            path: text(&v["path"])?,
            headers: headers(&v["headers"])?,
            body: zeros(&v["body"])?,
            max_bytes: number(&v["max_bytes"])?,
        }),
        "infer" => Ask::Infer(ModelRequest {
            model: text(&v["model"])?,
            turns: pairs(&v["turns"])?
                .into_iter()
                .map(|(role, text)| {
                    let role = match role.as_str() {
                        "instructions" => Role::Instructions,
                        "user" => Role::User,
                        "agent" => Role::Agent,
                        _ => return None,
                    };
                    Some(Turn { role, text })
                })
                .collect::<Option<_>>()?,
            max_output_tokens: number(&v["max_output_tokens"])?,
        }),
        other => panic!("unknown ask {other}"),
    })
}

fn action(kind: &str, v: &Value) -> Option<Action> {
    Some(match kind {
        "put-value" => Action::PutValue(ValueWrite {
            key: text(&v["key"])?,
            data: zeros(&v["data"])?,
            readers: readers(&v["readers"])?,
        }),
        "delete-value" => Action::DeleteValue(text(v)?),
        "put-file" => Action::PutFile(FileWrite {
            name: text(&v["name"])?,
            media_type: text(&v["media_type"])?,
            parts: v["parts"]
                .as_array()?
                .iter()
                .map(text)
                .collect::<Option<_>>()?,
            readers: readers(&v["readers"])?,
        }),
        "delete-file" => Action::DeleteFile(text(v)?),
        "set-timer" => Action::SetTimer(Timer {
            name: text(&v["name"])?,
            delay_seconds: number(&v["delay_seconds"])?,
            repeat_seconds: match v.get("repeat_seconds") {
                None => None,
                Some(seconds) => Some(number(seconds)?),
            },
            payload: zeros(&v["payload"])?,
        }),
        "cancel-timer" => Action::CancelTimer(text(v)?),
        "command" => {
            let command = Command {
                binding: text(&v["binding"])?,
                payload: zeros(&v["payload"])?,
            };
            match v["kind"].as_str()? {
                "send" => Action::Send(command),
                "tool" => Action::Tool(command),
                "build" => Action::Build(command),
                "propose-release" => Action::ProposeRelease(command),
                "start-service" => Action::StartService(command),
                _ => return None,
            }
        }
        other => panic!("unknown action {other}"),
    })
}

fn list<T: Clone>(v: &Value, one: fn(&str, &Value) -> Option<T>) -> Option<Vec<T>> {
    let mut out = Vec::new();
    for item in v.as_array()? {
        let (kind, value, times) = entry(item)?;
        out.extend(vec![one(kind, value)?; times]);
    }
    Some(out)
}

fn step(v: &Value) -> Option<Step> {
    match (v.get("pause"), v.get("done")) {
        (Some(p), None) => Some(Step::Pause(Pause {
            asks: list(&p["asks"], ask)?,
            memo: zeros(&p["memo"])?,
        })),
        (None, Some(d)) => {
            let reply = match d.get("reply") {
                None => None,
                Some(r) => Some(Reply {
                    payload: zeros(&r["payload"])?,
                    web: match r.get("web") {
                        None => None,
                        Some(w) => Some(WebReply {
                            status: number(&w["status"])?.try_into().ok()?,
                            headers: headers(&w["headers"])?,
                        }),
                    },
                }),
            };
            let actions = list(&d["actions"], action)?;
            Some(Step::Done(Decision { reply, actions }))
        }
        _ => None,
    }
}

#[test]
fn shared_steps_have_the_expected_form() {
    let file: Value = serde_json::from_str(FILE).unwrap();
    let cases = file["cases"].as_array().unwrap();
    assert!(cases.len() > 100);
    for case in cases {
        let got = step(&case["step"]).map_or(Err(Refusal::Malformed), |s| step::check(&s));
        let want = match case["shape"].as_str().unwrap() {
            "ok" => Ok(()),
            "malformed" => Err(Refusal::Malformed),
            "limit" => Err(Refusal::Limit),
            other => panic!("unknown result {other}"),
        };
        assert_eq!(got, want, "{}", case["name"]);
    }
}

#[test]
fn shared_limits_match() {
    let file: Value = serde_json::from_str(FILE).unwrap();
    let want = [
        ("steps", step::MAX_STEPS as usize),
        ("asks", step::MAX_ASKS),
        ("actions", step::MAX_ACTIONS),
        ("step_bytes", step::MAX_STEP_BYTES),
        ("memo_bytes", step::MAX_MEMO_BYTES),
        ("reply_bytes", step::MAX_REPLY_BYTES),
        ("value_bytes", step::MAX_VALUE_BYTES),
        ("part_bytes", step::MAX_PART_BYTES),
        ("file_parts", step::MAX_FILE_PARTS),
        ("read_bytes", step::MAX_READ_BYTES as usize),
        ("list_entries", step::MAX_LIST_ENTRIES as usize),
        ("name_bytes", step::MAX_NAME_BYTES),
        ("path_bytes", step::MAX_PATH_BYTES),
        ("headers", step::MAX_HEADERS),
        ("header_bytes", step::MAX_HEADER_BYTES),
        ("web_body_bytes", step::MAX_WEB_BODY_BYTES),
        ("turns", step::MAX_TURNS),
        ("output_tokens", step::MAX_OUTPUT_TOKENS as usize),
        ("payload_bytes", step::MAX_PAYLOAD_BYTES),
        ("timers", step::MAX_TIMERS as usize),
        ("min_timer_seconds", step::MIN_TIMER_SECONDS as usize),
        ("max_timer_seconds", step::MAX_TIMER_SECONDS as usize),
    ];
    let limits = file["limits"].as_object().unwrap();
    assert_eq!(limits.len(), want.len());
    for (name, value) in want {
        assert_eq!(limits[name].as_u64(), Some(value as u64), "{name}");
    }
}
