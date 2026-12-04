//! The shells (`incumbent.rs`, `supervisor.rs`, `role.rs`) execute what the
//! kernels decide. A catch-all arm (`_ =>`, or a bare binding) on a `match`
//! over a kernel `Action`/`Event`/`Failure`/`Done` would make a newly added
//! kernel variant compile into "do nothing". This scan fails if one appears,
//! so adding a kernel variant is a compile error in every shell instead.

/// Blank out comments, string and char literals (keeping layout) so braces
/// and `=>` inside them cannot confuse the scan.
fn strip(src: &str) -> String {
    let b = src.as_bytes();
    let mut out = b.to_vec();
    let mut i = 0;
    while i < b.len() {
        let blank = |out: &mut Vec<u8>, from: usize, to: usize| {
            for x in &mut out[from..to] {
                if *x != b'\n' {
                    *x = b' ';
                }
            }
        };
        if b[i] == b'/' && b.get(i + 1) == Some(&b'/') {
            let e = src[i..].find('\n').map_or(b.len(), |n| i + n);
            blank(&mut out, i, e);
            i = e;
        } else if b[i] == b'/' && b.get(i + 1) == Some(&b'*') {
            let e = src[i..].find("*/").map_or(b.len(), |n| i + n + 2);
            blank(&mut out, i, e);
            i = e;
        } else if b[i] == b'"' {
            let mut j = i + 1;
            while j < b.len() && b[j] != b'"' {
                j += if b[j] == b'\\' { 2 } else { 1 };
            }
            blank(&mut out, i + 1, j.min(b.len()));
            i = j + 1;
        } else if b[i] == b'\'' && b.get(i + 2) == Some(&b'\'') {
            i += 3; // 'x'
        } else if b[i] == b'\'' && b.get(i + 1) == Some(&b'\\') {
            let e = src[i + 2..].find('\'').map_or(b.len(), |n| i + 2 + n + 1);
            blank(&mut out, i + 1, e - 1);
            i = e;
        } else {
            i += 1;
        }
    }
    String::from_utf8(out).unwrap()
}

/// Kernel paths as the shells name them.
const KERNEL_PATHS: &[&str] = &["ik::", "sk::", "nk::"];

/// One `match` block: the text of each top-level arm pattern.
fn match_arms(s: &str) -> Vec<(usize, Vec<String>)> {
    let b = s.as_bytes();
    let mut found = vec![];
    let mut from = 0;
    while let Some(p) = s[from..].find("match ") {
        let at = from + p;
        from = at + 6;
        if at > 0 && (b[at - 1].is_ascii_alphanumeric() || b[at - 1] == b'_') {
            continue;
        }
        // The block's `{`: the first one outside parentheses/brackets.
        let mut depth = 0i32;
        let mut open = None;
        for (k, &c) in b.iter().enumerate().skip(from) {
            match c {
                b'(' | b'[' => depth += 1,
                b')' | b']' => depth -= 1,
                b'{' if depth == 0 => {
                    open = Some(k);
                    break;
                }
                b';' if depth == 0 => break,
                _ => {}
            }
        }
        let Some(open) = open else { continue };
        // Walk the block, splitting top-level arms.
        let mut arms = vec![];
        let (mut d, mut k) = (0i32, open + 1);
        let mut pat_start = k;
        let mut in_body = false;
        while k < b.len() {
            let c = b[k];
            match c {
                b'(' | b'[' | b'{' => d += 1,
                b')' | b']' => d -= 1,
                b'}' if d == 0 => break,
                b'}' => {
                    d -= 1;
                    if in_body && d == 0 {
                        in_body = false;
                        pat_start = k + 1;
                        if b.get(k + 1) == Some(&b',') {
                            pat_start = k + 2;
                        }
                    }
                }
                b'=' if d == 0 && !in_body && b.get(k + 1) == Some(&b'>') => {
                    arms.push(s[pat_start..k].trim().to_string());
                    in_body = true;
                    k += 1;
                }
                b',' if d == 0 && in_body => {
                    in_body = false;
                    pat_start = k + 1;
                }
                _ => {}
            }
            k += 1;
        }
        found.push((at, arms));
    }
    found
}

/// Is `pat` an arm that matches anything (`_`, `x`, `other if ..`, `_ if ..`)?
fn is_catch_all(pat: &str) -> bool {
    let head = pat.split(" if ").next().unwrap().trim();
    let head = head.trim_start_matches('|').trim();
    head == "_"
        || (!head.is_empty()
            && head.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
            && head.chars().next().unwrap().is_ascii_lowercase()
            && !head.contains("::"))
}

/// Violations: matches whose arms name a kernel type and also contain a
/// catch-all arm.
fn violations(file: &str, src: &str) -> Vec<String> {
    let s = strip(src);
    let mut v = vec![];
    for (at, arms) in match_arms(&s) {
        let kernel = arms
            .iter()
            .any(|a| KERNEL_PATHS.iter().any(|k| a.contains(k)));
        if !kernel {
            continue;
        }
        for a in arms.iter().filter(|a| is_catch_all(a)) {
            let line = s[..at].matches('\n').count() + 1;
            v.push(format!(
                "{file}:{line}: catch-all arm `{a}` in a match over kernel types"
            ));
        }
    }
    v
}

/// Production code only: the unit-test module (last in each file) may use
/// whatever it likes.
fn production(src: &str) -> &str {
    src.split("#[cfg(test)]\nmod tests").next().unwrap()
}

#[test]
fn shells_match_every_kernel_variant_explicitly() {
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut all = vec![];
    let mut kernel_matches = 0;
    for f in ["incumbent.rs", "supervisor.rs", "role.rs"] {
        let src = std::fs::read_to_string(dir.join(f)).unwrap();
        let src = production(&src);
        kernel_matches += match_arms(&strip(src))
            .iter()
            .filter(|(_, arms)| {
                arms.iter()
                    .any(|a| KERNEL_PATHS.iter().any(|k| a.contains(k)))
            })
            .count();
        all.extend(violations(f, src));
    }
    // The scan must be looking at the shells' drive loops, not at nothing.
    assert!(
        kernel_matches >= 5,
        "scan found only {kernel_matches} matches over kernel types"
    );
    assert!(all.is_empty(), "{}", all.join("\n"));
}

#[test]
fn the_scan_flags_a_catch_all_over_a_kernel_action() {
    let bad = "fn f(a: ik::Action) { match a { ik::Action::ReadFrame => {} _ => {} } }";
    assert_eq!(violations("bad.rs", bad).len(), 1);
    let bad = "fn f(a: sk::Action) { match a { sk::Action::ReadMore => 1, other => 2 } }";
    assert_eq!(violations("bad.rs", bad).len(), 1);
    let bad =
        "fn f(a: nk::Action) { match a {\n nk::Action::Begun => { x() }\n _ if y => { z() }\n } }";
    assert_eq!(violations("bad.rs", bad).len(), 1);
    // A catch-all over a non-kernel type is fine, as is an exhaustive match.
    let ok = "fn f(m: Message, a: ik::Action) { match m { Message::A => {} _ => {} } \
              match a { ik::Action::ReadFrame => {} ik::Action::Exit(ik::ExitKind::Committed) => {} } }";
    assert!(violations("ok.rs", ok).is_empty());
}
