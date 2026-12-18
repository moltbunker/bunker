const PAPERS: &str = include_str!("../../../../tests/fixtures/papers.tsv");
const MAX_INPUT: usize = 262_144;
const MAX_REPLY: usize = 65_536;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Error {
    Malformed,
    Unsupported,
}

// The pinned corpus is ordered by unique ID. Validate that invariant in the
// build fixtures, keeping the guest independent of a database or filesystem.
pub fn lookup(route: &str, payload: &[u8]) -> Result<Vec<u8>, Error> {
    if payload.len() > MAX_INPUT {
        return Err(Error::Malformed);
    }
    let input = str::from_utf8(payload).map_err(|_| Error::Malformed)?;
    let query = match route {
        "search" => input.trim().to_ascii_lowercase(),
        "document" => String::new(),
        _ => return Err(Error::Unsupported),
    };
    let mut reply = Vec::new();
    for row in PAPERS.lines() {
        let (id, title) = row.split_once('\t').ok_or(Error::Malformed)?;
        if route == "document" && input == id {
            if title.len() > MAX_REPLY {
                return Err(Error::Malformed);
            }
            return Ok(title.as_bytes().to_vec());
        }
        if !query.is_empty() && title.to_ascii_lowercase().contains(&query) {
            let separator = usize::from(!reply.is_empty());
            if reply.len() + separator + id.len() > MAX_REPLY {
                return Err(Error::Malformed);
            }
            if separator != 0 {
                reply.push(b'\n');
            }
            reply.extend_from_slice(id.as_bytes());
        }
    }
    if route == "document" {
        return Err(Error::Unsupported);
    }
    Ok(reply)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bounded_immutable_corpus_is_sorted_and_unique() {
        let mut previous = "";
        assert!(PAPERS.ends_with('\n'));
        for row in PAPERS.lines() {
            let (id, title) = row.split_once('\t').unwrap();
            assert!(id > previous && id.is_ascii());
            assert!(!title.is_empty() && !title.contains('\t'));
            assert_eq!(lookup("document", id.as_bytes()).unwrap(), title.as_bytes());
            previous = id;
        }
    }

    #[test]
    fn public_fixtures() {
        let cases: Vec<serde_json::Value> =
            serde_json::from_str(include_str!("../../../../tests/fixtures/papers.json")).unwrap();
        for case in cases {
            let route = case["route"].as_str().unwrap();
            let input = case["input"].as_str().unwrap().as_bytes();
            let expected = match case["reply"].as_str() {
                Some(reply) => Ok(reply.as_bytes().to_vec()),
                None => {
                    assert_eq!(case["failure"], "unsupported");
                    Err(Error::Unsupported)
                }
            };
            assert_eq!(lookup(route, input), expected);
        }
    }

    #[test]
    fn reject_invalid_text_or_unbounded_input() {
        for route in ["search", "document"] {
            assert_eq!(lookup(route, &[0xff]), Err(Error::Malformed));
            assert_eq!(
                lookup(route, &vec![b'a'; MAX_INPUT + 1]),
                Err(Error::Malformed)
            );
        }
        assert_eq!(lookup("document", b" p001 "), Err(Error::Unsupported));
        assert_eq!(lookup("search", b"\t "), Ok(vec![]));
    }
}
