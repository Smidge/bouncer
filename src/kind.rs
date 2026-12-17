//! Secret types: what a value holds, how it is checked when it is stored, and how `get` and
//! `exec` hand it out.
//!
//! Every value is stored as UTF-8 text. `binary` values are stored base64-encoded and
//! decoded by the client. Error messages here never quote a value: they name a line, a
//! column or a variable name.

use std::path::Path;

use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Kind {
    /// A single value: a token, a password, a URL. The default.
    #[default]
    String,
    /// A decimal number, kept exactly as written.
    Number,
    /// A JSON document (a service-account key, a config blob).
    Json,
    /// A dotenv file: `NAME=value` lines. `exec` puts every variable in the environment.
    Env,
    /// A Markdown document.
    Markdown,
    /// Any other text file (a PEM key, a kubeconfig, an ini file).
    Text,
    /// Arbitrary bytes, stored base64-encoded (a .p12 keystore, a keytab).
    Binary,
}

/// Values of `env` variables and JSON strings shorter than this are not redacted on their
/// own by `exec` (the whole value always is): short values such as `1` or `true` would
/// redact unrelated output.
pub const MIN_REDACT_PART: usize = 8;

impl Kind {
    pub const ALL: [Kind; 7] = [
        Kind::String,
        Kind::Number,
        Kind::Json,
        Kind::Env,
        Kind::Markdown,
        Kind::Text,
        Kind::Binary,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            Kind::String => "string",
            Kind::Number => "number",
            Kind::Json => "json",
            Kind::Env => "env",
            Kind::Markdown => "markdown",
            Kind::Text => "text",
            Kind::Binary => "binary",
        }
    }

    /// Accepts the names above and a few common aliases.
    pub fn parse(s: &str) -> Option<Kind> {
        Some(match s.to_ascii_lowercase().as_str() {
            "string" | "str" | "secret" => Kind::String,
            "number" | "num" | "int" | "integer" => Kind::Number,
            "json" => Kind::Json,
            "env" | "dotenv" | ".env" => Kind::Env,
            "markdown" | "md" => Kind::Markdown,
            "text" | "txt" | "file" => Kind::Text,
            "binary" | "bin" | "bytes" => Kind::Binary,
            _ => return None,
        })
    }

    pub fn is_string(&self) -> bool {
        *self == Kind::String
    }

    /// Whether `set` strips one trailing newline (unless `--raw`). File types keep their
    /// content exactly.
    pub fn strips_newline(self) -> bool {
        matches!(self, Kind::String | Kind::Number)
    }

    /// Whether `exec` writes it to a file by default (it cannot go into an environment
    /// variable).
    pub fn file_by_default(self) -> bool {
        self == Kind::Binary
    }

    /// The extension `exec` gives a file of this type when the secret's name has none.
    pub fn extension(self) -> Option<&'static str> {
        match self {
            Kind::Json => Some("json"),
            Kind::Env => Some("env"),
            Kind::Markdown => Some("md"),
            Kind::Text => Some("txt"),
            Kind::String | Kind::Number | Kind::Binary => None,
        }
    }

    /// The type a file's name suggests: `.env`, `.env.*` and `*.env`, `.json`, `.md` and
    /// `.markdown`, `.txt`. None for anything else (the caller decides between text and
    /// binary from the content).
    pub fn from_path(path: &Path) -> Option<Kind> {
        let name = path.file_name()?.to_str()?.to_ascii_lowercase();
        if name == ".env" || name.starts_with(".env.") || name.ends_with(".env") {
            return Some(Kind::Env);
        }
        let ext = name.rsplit_once('.').map(|(_, e)| e)?;
        match ext {
            "json" => Some(Kind::Json),
            "md" | "markdown" => Some(Kind::Markdown),
            "txt" => Some(Kind::Text),
            _ => None,
        }
    }

    /// Checks that `value` is a valid value of this type. Never quotes the value.
    pub fn validate(self, value: &str) -> Result<(), String> {
        match self {
            Kind::String | Kind::Markdown | Kind::Text => Ok(()),
            Kind::Number if valid_number(value) => Ok(()),
            Kind::Number => Err(
                "not a number (digits, with an optional sign, decimal point \
                                 and exponent, such as 42, -1.5 or 6.02e23)"
                    .into(),
            ),
            // The same parser `field` and `redaction_parts` use, so anything stored here can
            // be looked into later (it refuses numbers such as 1e400 that a lazier check
            // would let through).
            Kind::Json => serde_json::from_str::<serde_json::Value>(value)
                .map(|_| ())
                .map_err(|e| format!("not valid JSON (line {}, column {})", e.line(), e.column())),
            Kind::Env => match parse_env(value)? {
                vars if vars.is_empty() => Err("the env file sets no variables".into()),
                _ => Ok(()),
            },
            Kind::Binary => match decode_base64(value) {
                Some(b) if b.is_empty() => Err("empty".into()),
                Some(_) => Ok(()),
                None => Err("not base64 (store binary values with --type binary or --file)".into()),
            },
        }
    }

    /// The bytes of a stored value: base64-decoded for `binary`, the text otherwise.
    pub fn bytes(self, value: &str) -> Option<Zeroizing<Vec<u8>>> {
        match self {
            Kind::Binary => decode_base64(value),
            _ => Some(Zeroizing::new(value.as_bytes().to_vec())),
        }
    }
}

impl std::fmt::Display for Kind {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// An optional sign, digits with an optional fractional part, an optional exponent.
/// Leading zeros are allowed; the value is kept as written.
pub fn valid_number(s: &str) -> bool {
    let b = s.as_bytes();
    let mut i = usize::from(matches!(b.first(), Some(b'+' | b'-')));
    let digits = |i: &mut usize| {
        let start = *i;
        while b.get(*i).is_some_and(u8::is_ascii_digit) {
            *i += 1;
        }
        *i > start
    };
    if !digits(&mut i) {
        return false;
    }
    if b.get(i) == Some(&b'.') {
        i += 1;
        if !digits(&mut i) {
            return false;
        }
    }
    if matches!(b.get(i), Some(b'e' | b'E')) {
        i += 1;
        if matches!(b.get(i), Some(b'+' | b'-')) {
            i += 1;
        }
        if !digits(&mut i) {
            return false;
        }
    }
    i == b.len()
}

/// `[A-Za-z_][A-Za-z0-9_]*`
pub fn valid_env_name(s: &str) -> bool {
    !s.is_empty()
        && s.bytes()
            .enumerate()
            .all(|(i, b)| b == b'_' || b.is_ascii_alphabetic() || (i > 0 && b.is_ascii_digit()))
}

/// Parses a dotenv file into its variables, in order.
///
/// - Blank lines and lines starting with `#` are skipped; `export ` before a name is allowed.
/// - `NAME=value`: the name is `[A-Za-z_][A-Za-z0-9_]*`; spaces around `=` are allowed.
/// - Unquoted values run to the end of the line, without surrounding spaces; a `#` after a
///   space (or at the start) begins a comment.
/// - `'single quoted'` values are literal and may span lines.
/// - `"double quoted"` values may span lines and understand `\n`, `\r`, `\t`, `\"`, `\\`
///   and `\$`; any other backslash is kept.
/// - Nothing is interpolated: `$OTHER` stays as written.
/// - A name set twice is an error.
pub fn parse_env(text: &str) -> Result<Vec<(String, Zeroizing<String>)>, String> {
    let b = text.as_bytes();
    let mut out: Vec<(String, Zeroizing<String>)> = Vec::new();
    // Name -> the line it was set on. Error messages give line numbers only: in a malformed
    // file, what looks like a name may be part of a secret, and of any length.
    let mut seen = std::collections::HashMap::new();
    let (mut i, mut line) = (0usize, 1usize);
    let blank = |c: u8| c == b' ' || c == b'\t' || c == b'\r';
    loop {
        while i < b.len() && blank(b[i]) {
            i += 1;
        }
        if i == b.len() {
            break;
        }
        if b[i] == b'\n' {
            line += 1;
            i += 1;
            continue;
        }
        if b[i] == b'#' {
            while i < b.len() && b[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        if text[i..].starts_with("export") && b.get(i + 6).is_some_and(|&c| c == b' ' || c == b'\t')
        {
            // `export = x` sets a variable named export.
            let mut k = i + 6;
            while k < b.len() && blank(b[k]) {
                k += 1;
            }
            if b.get(k) != Some(&b'=') {
                i = k;
            }
        }
        let start = i;
        while i < b.len() && (b[i].is_ascii_alphanumeric() || b[i] == b'_') {
            i += 1;
        }
        let name = &text[start..i];
        if !valid_env_name(name) {
            return Err(format!(
                "line {line}: expected NAME=VALUE with NAME matching [A-Za-z_][A-Za-z0-9_]*"
            ));
        }
        while i < b.len() && blank(b[i]) {
            i += 1;
        }
        if b.get(i) != Some(&b'=') {
            // Until there is an `=`, the "name" may be a value pasted on its own line: never
            // repeat it.
            return Err(format!("line {line}: expected NAME=VALUE"));
        }
        i += 1;
        while i < b.len() && (b[i] == b' ' || b[i] == b'\t') {
            i += 1;
        }
        let first_line = line;
        let mut value = Zeroizing::new(Vec::new());
        match b.get(i) {
            Some(&q @ (b'\'' | b'"')) => {
                i += 1;
                loop {
                    let Some(&c) = b.get(i) else {
                        return Err(format!(
                            "line {first_line}: a quoted value has no closing quote"
                        ));
                    };
                    i += 1;
                    match c {
                        _ if c == q => break,
                        b'\\' if q == b'"' => {
                            let mapped = match b.get(i) {
                                Some(b'n') => Some(b'\n'),
                                Some(b'r') => Some(b'\r'),
                                Some(b't') => Some(b'\t'),
                                Some(&e @ (b'"' | b'\\' | b'$')) => Some(e),
                                _ => None,
                            };
                            match mapped {
                                Some(m) => {
                                    value.push(m);
                                    i += 1;
                                }
                                None => value.push(b'\\'),
                            }
                        }
                        b'\n' => {
                            line += 1;
                            value.push(c);
                        }
                        _ => value.push(c),
                    }
                }
                while i < b.len() && blank(b[i]) {
                    i += 1;
                }
                match b.get(i) {
                    None | Some(b'\n') => {}
                    Some(b'#') => {
                        while i < b.len() && b[i] != b'\n' {
                            i += 1;
                        }
                    }
                    Some(_) => {
                        return Err(format!(
                            "line {line}: unexpected text after a closing quote"
                        ));
                    }
                }
            }
            _ => {
                let end = text[i..].find('\n').map_or(b.len(), |n| i + n);
                let mut v = &b[i..end];
                if let Some(p) = v.iter().enumerate().position(|(k, &c)| {
                    c == b'#' && (k == 0 || v[k - 1] == b' ' || v[k - 1] == b'\t')
                }) {
                    v = &v[..p];
                }
                while let Some((&last, rest)) = v.split_last()
                    && blank(last)
                {
                    v = rest;
                }
                value.extend_from_slice(v);
                i = end;
            }
        }
        if seen.contains_key(name) {
            return Err(format!(
                "line {first_line}: sets a variable already set on line {}",
                seen[name]
            ));
        }
        // Quotes and escapes are ASCII, so the value is still UTF-8.
        let value = String::from_utf8(std::mem::take(&mut *value))
            .map_err(|_| format!("line {first_line}: the value is not UTF-8"))?;
        seen.insert(name, first_line);
        out.push((name.to_string(), Zeroizing::new(value)));
    }
    Ok(out)
}

/// One field of a structured value: a variable of an `env` secret, or a member of a `json`
/// secret by dotted path (`a.b.0.c`, numbers index arrays) or JSON Pointer (`/a/b/0/c`).
/// A JSON string comes back as its text (type `string`), anything else as JSON.
pub fn field(kind: Kind, value: &str, field: &str) -> Result<(Zeroizing<String>, Kind), String> {
    match kind {
        Kind::Env => parse_env(value)?
            .into_iter()
            .find(|(n, _)| n == field)
            .map(|(_, v)| (v, Kind::String))
            .ok_or_else(|| format!("the env file does not set {field}")),
        Kind::Json => {
            let doc: serde_json::Value =
                serde_json::from_str(value).map_err(|_| "the stored value is not valid JSON")?;
            let node = if field.starts_with('/') {
                doc.pointer(field)
            } else {
                field.split('.').try_fold(&doc, |node, seg| match node {
                    serde_json::Value::Object(m) => m.get(seg),
                    serde_json::Value::Array(a) => seg.parse::<usize>().ok().and_then(|i| a.get(i)),
                    _ => None,
                })
            };
            match node {
                None => Err(format!("the JSON document has no field `{field}`")),
                Some(serde_json::Value::String(s)) => Ok((Zeroizing::new(s.clone()), Kind::String)),
                Some(serde_json::Value::Number(n)) => {
                    Ok((Zeroizing::new(n.to_string()), Kind::Number))
                }
                Some(other) => Ok((Zeroizing::new(other.to_string()), Kind::Json)),
            }
        }
        other => Err(format!(
            "fields can only be taken from env and json secrets, not from a {other} secret"
        )),
    }
}

/// What `exec` redacts from a value's output: the whole value (its bytes, for binary), and
/// for `env` and `json` secrets each variable value or string of at least
/// `MIN_REDACT_PART` bytes. JSON strings are taken from the document's text, so every
/// occurrence counts (duplicate keys too), each in three forms: as written in the file,
/// decoded, and escaped the standard way. Object keys are not redacted. Fails if the value
/// does not parse as its type, so a redaction is never silently weaker than documented.
pub fn redaction_parts(kind: Kind, value: &str) -> Result<Vec<Zeroizing<Vec<u8>>>, String> {
    let mut parts = vec![kind.bytes(value).ok_or("the stored value is not base64")?];
    let mut add = |s: &str| {
        if s.len() >= MIN_REDACT_PART {
            parts.push(Zeroizing::new(s.as_bytes().to_vec()));
        }
    };
    match kind {
        Kind::Env => {
            for (_, v) in parse_env(value)? {
                add(&v);
            }
        }
        Kind::Json => {
            serde_json::from_str::<serde_json::Value>(value)
                .map_err(|_| "the stored value is not valid JSON")?;
            for raw in json_string_literals(value) {
                add(raw);
                let quoted = Zeroizing::new(format!("\"{raw}\""));
                let decoded: Zeroizing<String> = Zeroizing::new(
                    serde_json::from_str(&quoted)
                        .map_err(|_| "the stored value is not valid JSON")?,
                );
                add(&decoded);
                if let Ok(esc) = serde_json::to_string(&*decoded) {
                    let esc = Zeroizing::new(esc);
                    add(&esc[1..esc.len() - 1]);
                }
            }
        }
        _ => {}
    }
    parts.sort_unstable_by(|a, b| a.as_slice().cmp(b.as_slice()));
    parts.dedup_by(|a, b| a.as_slice() == b.as_slice());
    Ok(parts)
}

/// The text between the quotes of every string in a valid JSON document that is not an
/// object key, as written (escapes not decoded).
fn json_string_literals(text: &str) -> Vec<&str> {
    let b = text.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i < b.len() {
        if b[i] != b'"' {
            i += 1;
            continue;
        }
        let start = i + 1;
        let mut j = start;
        // In valid JSON a backslash is followed by an ASCII character, so `j` stays on
        // character boundaries.
        while j < b.len() && b[j] != b'"' {
            j += if b[j] == b'\\' { 2 } else { 1 };
        }
        if j >= b.len() {
            break;
        }
        let mut k = j + 1;
        while k < b.len() && matches!(b[k], b' ' | b'\t' | b'\n' | b'\r') {
            k += 1;
        }
        if b.get(k) != Some(&b':') {
            out.push(&text[start..j]);
        }
        i = j + 1;
    }
    out
}

/// Strict standard base64: padded, no whitespace, unused bits zero (so every byte string
/// has exactly one encoding). None if malformed.
pub fn decode_base64(s: &str) -> Option<Zeroizing<Vec<u8>>> {
    let val = |c: u8| -> Option<u32> {
        Some(match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            _ => return None,
        } as u32)
    };
    let clean = s.as_bytes();
    if !clean.len().is_multiple_of(4) {
        return None;
    }
    let mut out = Zeroizing::new(Vec::with_capacity(clean.len() / 4 * 3));
    let chunks = clean.len() / 4;
    for (n, c) in clean.chunks(4).enumerate() {
        let pad = c.iter().rev().take_while(|&&x| x == b'=').count();
        if pad > 2 || (pad > 0 && n + 1 != chunks) {
            return None;
        }
        let mut acc = 0u32;
        for &x in &c[..4 - pad] {
            acc = (acc << 6) | val(x)?;
        }
        // With one `=` the last character carries 2 unused bits, with two `=` 4.
        if acc & ((1 << (2 * pad)) - 1) != 0 {
            return None;
        }
        acc <<= 6 * pad as u32;
        let bytes = [(acc >> 16) as u8, (acc >> 8) as u8, acc as u8];
        out.extend_from_slice(&bytes[..3 - pad]);
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn env(text: &str) -> Vec<(String, String)> {
        parse_env(text)
            .unwrap()
            .into_iter()
            .map(|(k, v)| (k, v.to_string()))
            .collect()
    }

    fn pairs(p: &[(&str, &str)]) -> Vec<(String, String)> {
        p.iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect()
    }

    #[test]
    fn dotenv() {
        let text = "\
# comment
export A=plain value  # trailing comment
B = spaced
C='single # not a comment $X'
D=\"line1\\nline2 \\\"q\\\" \\$HOME \\x\"
E=pass#word
F=
G=\"multi
line\"   # after
H=#starts-with-comment
\r
I=crlf\r
";
        assert_eq!(
            env(text),
            pairs(&[
                ("A", "plain value"),
                ("B", "spaced"),
                ("C", "single # not a comment $X"),
                ("D", "line1\nline2 \"q\" $HOME \\x"),
                ("E", "pass#word"),
                ("F", ""),
                ("G", "multi\nline"),
                ("H", ""),
                ("I", "crlf"),
            ])
        );
        assert_eq!(env("exportX=1"), pairs(&[("exportX", "1")]));
        assert_eq!(env("export = x"), pairs(&[("export", "x")]));
        assert_eq!(env("export  A = x"), pairs(&[("A", "x")]));
        assert_eq!(env("K=ünïcödé ✓"), pairs(&[("K", "ünïcödé ✓")]));
    }

    #[test]
    fn dotenv_errors_name_lines_not_values() {
        let e = |t: &str| parse_env(t).unwrap_err();
        assert_eq!(
            e("A=1\nA=2"),
            "line 2: sets a variable already set on line 1"
        );
        assert!(e("\n\n1BAD=x").starts_with("line 3:"));
        assert_eq!(e("A 1"), "line 1: expected NAME=VALUE");
        // A value pasted on its own is never repeated, even when it looks like a name.
        let msg = e("A=1\nghp_fakeToken123abc\n");
        assert!(!msg.contains("ghp_fakeToken123abc"), "{msg}");
        assert_eq!(
            e("A=1\nB='open s3cr3t"),
            "line 2: a quoted value has no closing quote"
        );
        // Nothing before an `=` is repeated either: it may be the start of a pasted secret.
        for bad in [
            "fake_tok3n_part=\"x\" y",
            "fake_tok3n_part='x",
            "fake_tok3n_part=1\nfake_tok3n_part=2",
        ] {
            assert!(!e(bad).contains("fake_tok3n"), "{}", e(bad));
        }
        let msg = e("A=\"s3cr3t\" tail");
        assert!(msg.contains("after a closing quote") && !msg.contains("s3cr3t"));
        assert!(e("just-a-secret-value").starts_with("line 1:"));
        assert!(Kind::Env.validate("# nothing\n").is_err());
    }

    #[test]
    fn numbers() {
        for ok in [
            "0", "42", "-1", "+7", "3.14", "007", "6.02e23", "1E-9", "-0.5e+3",
        ] {
            assert!(valid_number(ok), "{ok}");
        }
        for bad in [
            "", "-", ".5", "5.", "1e", "1e+", "0x10", "1 ", " 1", "1,000", "NaN", "inf",
        ] {
            assert!(!valid_number(bad), "{bad}");
        }
    }

    #[test]
    fn validation_never_quotes_the_value() {
        let e = Kind::Json.validate("{\"k\": s3cr3t}").unwrap_err();
        assert!(
            e.starts_with("not valid JSON (line 1") && !e.contains("s3cr3t"),
            "{e}"
        );
        assert!(Kind::Json.validate("[1, {\"a\": null}]").is_ok());
        assert!(
            !Kind::Number
                .validate("s3cr3t")
                .unwrap_err()
                .contains("s3cr3t")
        );
        assert!(Kind::Markdown.validate("# Title\n").is_ok());
        assert!(Kind::Binary.validate("AAEC/w==").is_ok());
        assert!(Kind::Binary.validate("not base64!").is_err());
        assert!(Kind::Binary.validate("").is_err());
        // serde's lazy parse accepts this; the parser fields use does not.
        assert!(Kind::Json.validate("[1e400]").is_err());
    }

    #[test]
    fn fields() {
        let doc = r#"{"type":"service_account","private_key":"-----BEGIN\nKEY-----\n",
                      "n":12,"a":[{"x":"deep"}],"o":{"k.dot":true}}"#;
        let f = |p: &str| field(Kind::Json, doc, p).map(|(v, k)| (v.to_string(), k));
        assert_eq!(f("type").unwrap(), ("service_account".into(), Kind::String));
        assert_eq!(f("private_key").unwrap().0, "-----BEGIN\nKEY-----\n");
        assert_eq!(f("n").unwrap(), ("12".into(), Kind::Number));
        assert_eq!(f("a.0.x").unwrap().0, "deep");
        assert_eq!(f("/a/0/x").unwrap().0, "deep");
        assert_eq!(f("/o/k.dot").unwrap(), ("true".into(), Kind::Json));
        assert_eq!(f("o").unwrap(), ("{\"k.dot\":true}".into(), Kind::Json));
        assert!(f("missing").is_err() && f("a.9").is_err() && f("a.x").is_err());
        let (v, k) = field(Kind::Env, "A=1\nB=two", "B").unwrap();
        assert_eq!((v.as_str(), k), ("two", Kind::String));
        assert!(field(Kind::Env, "A=1", "B").is_err());
        assert!(
            field(Kind::String, "x", "a")
                .unwrap_err()
                .contains("string")
        );
    }

    #[test]
    fn redaction_parts_cover_fields() {
        let s = |p: Result<Vec<Zeroizing<Vec<u8>>>, String>| -> Vec<String> {
            let mut v: Vec<String> = p
                .unwrap()
                .iter()
                .map(|x| String::from_utf8_lossy(x).into_owned())
                .collect();
            v.sort();
            v
        };
        let sorted = |v: &[&str]| {
            let mut v: Vec<String> = v.iter().map(|x| x.to_string()).collect();
            v.sort();
            v
        };
        let text = "A=1\nTOKEN=abcdefgh123\nSHORT=abc\n";
        assert_eq!(
            s(redaction_parts(Kind::Env, text)),
            sorted(&[text, "abcdefgh123"])
        );
        // Every occurrence (a duplicate key too), as written, decoded and re-escaped; keys
        // and short strings are left alone.
        let doc = r#"{"t":"tiny","private_key":"line1\nline2-long","k":"first-value","k":"fake\/second"}"#;
        assert_eq!(
            s(redaction_parts(Kind::Json, doc)),
            sorted(&[
                doc,
                "line1\nline2-long",
                "line1\\nline2-long",
                "first-value",
                "fake\\/second",
                "fake/second",
            ])
        );
        assert!(redaction_parts(Kind::Json, "{bad").is_err());
        assert!(redaction_parts(Kind::Env, "no equals").is_err());
        assert_eq!(s(redaction_parts(Kind::Binary, "aGk=")), sorted(&["hi"]));
        assert_eq!(s(redaction_parts(Kind::String, "x")), sorted(&["x"]));
    }

    #[test]
    fn base64_round_trip() {
        for n in 0..70u8 {
            let data: Vec<u8> = (0..n).map(|i| i.wrapping_mul(37)).collect();
            let enc = crate::util::base64(&data);
            assert_eq!(decode_base64(&enc).unwrap().as_slice(), &data[..]);
        }
        assert_eq!(decode_base64("aGVsbG8=").unwrap().as_slice(), b"hello");
        // Whitespace, non-zero unused bits and misplaced padding are all refused.
        for bad in [
            "a",
            "aGk",
            "a===",
            "aG=k",
            "aGk=aGk=",
            "aGk*",
            "aGVs\nbG8=",
            " ",
            "aGl=",
            "aR==",
        ] {
            assert!(decode_base64(bad).is_none(), "{bad}");
        }
    }

    #[test]
    fn names_and_paths() {
        for k in Kind::ALL {
            assert_eq!(Kind::parse(k.as_str()), Some(k));
        }
        assert_eq!(Kind::parse("MD"), Some(Kind::Markdown));
        assert_eq!(Kind::parse("yaml"), None);
        let p = |s: &str| Kind::from_path(Path::new(s));
        assert_eq!(p("/x/.env"), Some(Kind::Env));
        assert_eq!(p(".env.production"), Some(Kind::Env));
        assert_eq!(p("prod.env"), Some(Kind::Env));
        assert_eq!(p("sa.JSON"), Some(Kind::Json));
        assert_eq!(p("notes.md"), Some(Kind::Markdown));
        assert_eq!(p("a.txt"), Some(Kind::Text));
        assert_eq!(p("cert.p12"), None);
        assert_eq!(p("Makefile"), None);
    }
}
