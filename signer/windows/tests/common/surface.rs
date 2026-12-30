//! Reading the core's own source, for what no compiler check can see: that nothing outside the test tree
//! implements a platform port, and that no public function was added to a type that guards one.
//!
//! The reader drops comments and literals, then looks at `impl` headers and `pub fn` items by token, so the
//! spelling of a path, generics and `where` clauses do not matter. It does not expand macros.

use std::path::{Path, PathBuf};

/// Every `.rs` file under `dir` of the crate, at any depth.
pub fn rust_files(dir: &str) -> Vec<PathBuf> {
    let mut pending = vec![Path::new(env!("CARGO_MANIFEST_DIR")).join(dir)];
    let mut found = Vec::new();
    while let Some(next) = pending.pop() {
        for entry in std::fs::read_dir(next).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                pending.push(path);
            } else if path.extension().map_or(false, |e| e == "rs") {
                found.push(path);
            }
        }
    }
    found.sort();
    found
}

/// The source with comments, string literals and character literals blanked.
pub fn code(source: &str) -> String {
    let text: Vec<char> = source.chars().collect();
    let at = |i: usize| text.get(i).copied().unwrap_or('\0');
    let mut out = String::new();
    let mut i = 0;
    while i < text.len() {
        let c = text[i];
        if c == '/' && at(i + 1) == '/' {
            while i < text.len() && text[i] != '\n' {
                i += 1;
            }
        } else if c == '/' && at(i + 1) == '*' {
            let mut depth = 0;
            while i < text.len() {
                if text[i] == '/' && at(i + 1) == '*' {
                    depth += 1;
                    i += 2;
                } else if text[i] == '*' && at(i + 1) == '/' {
                    depth -= 1;
                    i += 2;
                    if depth == 0 {
                        break;
                    }
                } else {
                    i += 1;
                }
            }
            out.push(' ');
        } else if c == 'r' && (at(i + 1) == '"' || at(i + 1) == '#') && raw_string_end(&text, i).is_some() {
            i = raw_string_end(&text, i).unwrap();
            out.push(' ');
        } else if c == '"' {
            i += 1;
            while i < text.len() && text[i] != '"' {
                i += if text[i] == '\\' { 2 } else { 1 };
            }
            i += 1;
            out.push(' ');
        } else if c == '\'' && (at(i + 1) == '\\' || at(i + 2) == '\'') {
            i += 2;
            while i < text.len() && text[i] != '\'' {
                i += 1;
            }
            i += 1;
            out.push(' ');
        } else {
            out.push(c);
            i += 1;
        }
    }
    out
}

/// Past the end of the raw string that starts at `start`, `None` when none does.
fn raw_string_end(text: &[char], start: usize) -> Option<usize> {
    let hashes = text[start + 1..].iter().take_while(|c| **c == '#').count();
    let mut i = start + 1 + hashes;
    if text.get(i) != Some(&'"') {
        return None;
    }
    i += 1;
    while i < text.len() {
        if text[i] == '"' && text[i + 1..].iter().take(hashes).filter(|c| **c == '#').count() == hashes {
            return Some(i + 1 + hashes);
        }
        i += 1;
    }
    Some(i)
}

/// Words and punctuation; `::` and `->` are one token each.
fn tokens(code: &str) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    let mut word = String::new();
    let mut chars = code.chars().peekable();
    while let Some(c) = chars.next() {
        if c.is_alphanumeric() || c == '_' {
            word.push(c);
            continue;
        }
        if !word.is_empty() {
            out.push(std::mem::take(&mut word));
        }
        if (c == ':' && chars.peek() == Some(&':')) || (c == '-' && chars.peek() == Some(&'>')) {
            out.push(format!("{c}{}", chars.next().unwrap()));
        } else if !c.is_whitespace() {
            out.push(c.to_string());
        }
    }
    if !word.is_empty() {
        out.push(word);
    }
    out
}

/// One `impl` block: the trait's own name when it implements one, the type's own name, and the block's tokens.
pub struct Impl {
    pub of: Option<String>,
    pub on: String,
    body: Vec<String>,
}

/// The last segment of the path that `header` starts with, past `&`, `dyn` and `!`.
fn name_of(header: &[String]) -> String {
    let mut name = String::new();
    for token in header {
        match token.as_str() {
            "&" | "dyn" | "!" | "mut" | "::" => continue,
            word if word.chars().all(|c| c.is_alphanumeric() || c == '_') && word != "where" => name = word.to_string(),
            _ => break,
        }
    }
    name
}

pub fn impls(source: &str) -> Vec<Impl> {
    let all = tokens(&code(source));
    let mut out = Vec::new();
    for start in 0..all.len() {
        // `impl` opening an item, not the `impl Trait` of an argument or a result
        let before = start.checked_sub(1).map(|i| all[i].as_str());
        if all[start] != "impl" || !matches!(before, None | Some("}") | Some(";") | Some("{") | Some("]") | Some("unsafe")) {
            continue;
        }
        let Some(open) = (start..all.len()).find(|&i| all[i] == "{") else { continue };
        // the header without its generic arguments
        let mut depth = 0;
        let mut header = Vec::new();
        for token in &all[start + 1..open] {
            match token.as_str() {
                "<" => depth += 1,
                ">" => depth -= 1,
                _ if depth == 0 => header.push(token.clone()),
                _ => {}
            }
        }
        let split = header.iter().position(|t| t == "for");
        let mut braces = 0;
        let mut end = open;
        while end < all.len() {
            braces += match all[end].as_str() {
                "{" => 1,
                "}" => -1,
                _ => 0,
            };
            if braces == 0 {
                break;
            }
            end += 1;
        }
        out.push(Impl {
            of: split.map(|at| name_of(&header[..at])),
            on: name_of(&header[split.map_or(0, |at| at + 1)..]),
            body: all[open..end].to_vec(),
        });
    }
    out
}

fn public_functions_in(all: &[String]) -> Vec<String> {
    let mut out = Vec::new();
    for (i, token) in all.iter().enumerate() {
        // `pub(crate)` is followed by `(` and so never reaches `fn`
        if token != "pub" {
            continue;
        }
        let after = all[i + 1..].iter().skip_while(|t| ["async", "const", "unsafe", "extern"].contains(&t.as_str()));
        let mut after = after.into_iter();
        if after.next().map(String::as_str) == Some("fn") {
            out.extend(after.next().cloned());
        }
    }
    out
}

/// Every `pub fn` of `source`, free or not.
pub fn public_functions(source: &str) -> Vec<String> {
    public_functions_in(&tokens(&code(source)))
}

impl Impl {
    pub fn public_functions(&self) -> Vec<String> {
        public_functions_in(&self.body)
    }
}

/// Whether `source` renames `name` on import, which would hide an implementation from a reader of headers.
pub fn renames(source: &str, name: &str) -> bool {
    tokens(&code(source)).windows(2).any(|pair| pair[0] == name && pair[1] == "as")
}

/// The attribute and visibility tokens right before `struct name`, back to the previous item.
pub fn declaration_of(source: &str, name: &str) -> Option<String> {
    let all = tokens(&code(source));
    let at = all.windows(2).position(|p| p[0] == "struct" && p[1] == name)?;
    let from = all[..at].iter().rposition(|t| t == "}" || t == ";").map_or(0, |i| i + 1);
    Some(all[from..at].join(" "))
}
