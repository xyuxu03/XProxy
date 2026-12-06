//! Shell-style statement and field splitting for control scripts.

use crate::control::error::ControlError;

/// Whether the grammar's `\` is an escape character: POSIX shells treat
/// it as one, but Windows paths (`C:\dir\file`, `\\server\share\x`)
/// must survive the field splitter verbatim — cmdline paths are not
/// escape sequences on Windows.
const BACKSLASH_ESCAPES: bool = cfg!(unix);

/// Split a script into statements on `;` and newlines, honouring quotes.
pub fn split_statements(input: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut current = String::new();
    let mut quote: Option<char> = None;
    let mut escaped = false;

    for ch in input.chars() {
        if escaped {
            current.push(ch);
            escaped = false;
            continue;
        }
        if ch == '\\' && quote != Some('\'') && BACKSLASH_ESCAPES {
            current.push(ch);
            escaped = true;
            continue;
        }
        if let Some(q) = quote {
            current.push(ch);
            if ch == q {
                quote = None;
            }
            continue;
        }
        match ch {
            '\'' | '"' => {
                quote = Some(ch);
                current.push(ch);
            }
            ';' | '\n' | '\r' => {
                if !current.trim().is_empty() {
                    out.push(current.trim().to_string());
                }
                current.clear();
            }
            _ => current.push(ch),
        }
    }
    if !current.trim().is_empty() {
        out.push(current.trim().to_string());
    }
    out
}

/// Split one statement into fields using shell-like quoting and escaping.
pub fn split_fields(line: &str) -> Result<Vec<String>, ControlError> {
    let mut out = Vec::new();
    let mut current = String::new();
    let mut quote: Option<char> = None;
    let mut escaped = false;
    let mut has_value = false;

    for ch in line.chars() {
        if escaped {
            current.push(ch);
            escaped = false;
            has_value = true;
            continue;
        }
        if ch == '\\' && quote != Some('\'') && BACKSLASH_ESCAPES {
            escaped = true;
            continue;
        }
        if let Some(q) = quote {
            if ch == q {
                quote = None;
            } else {
                current.push(ch);
            }
            has_value = true;
            continue;
        }
        match ch {
            '\'' | '"' => {
                quote = Some(ch);
                has_value = true;
            }
            ' ' | '\t' | '\r' | '\n' => {
                if has_value {
                    out.push(std::mem::take(&mut current));
                    has_value = false;
                }
            }
            _ => {
                current.push(ch);
                has_value = true;
            }
        }
    }

    if escaped {
        current.push('\\');
    }
    if quote.is_some() {
        return Err(ControlError::usage("unterminated quote"));
    }
    if has_value {
        out.push(current);
    }
    Ok(out)
}

/// Strip comments and blank statements from a script body.
pub fn script_lines(body: &str) -> Vec<String> {
    split_statements(body)
        .into_iter()
        .filter(|line| {
            let trimmed = line.trim_start();
            !trimmed.is_empty() && !trimmed.starts_with('#')
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn quotes_and_semicolons() {
        let statements = split_statements(r#"enter 1; label "a;b"; exit"#);
        assert_eq!(statements, vec!["enter 1", "label \"a;b\"", "exit"]);
        assert_eq!(
            split_fields(r#"label "a b" c d"#).unwrap(),
            vec!["label", "a b", "c", "d"]
        );
    }

    /// Unix keeps the historical POSIX escape: `c\ d` splits into one
    /// backslash-free field, and the trailing-backslash behaviour is
    /// unchanged. (This pins the cfg split the Windows paths rely on;
    /// the generic quote/semicolon assertions above stay cross-platform.)
    #[cfg(unix)]
    #[test]
    fn unix_backslash_remains_an_escape() {
        assert_eq!(
            split_fields(r#"label "a b" c\ d"#).unwrap(),
            vec!["label", "a b", "c d"],
            "quoted fields and the POSIX backslash escape live together"
        );
        assert_eq!(
            split_fields(r"file push a\ b c:\x").unwrap(),
            vec!["file", "push", "a b", "c:x"]
        );
        assert_eq!(split_fields("trailing\\").unwrap(), vec!["trailing\\"]);
    }

    /// Windows path shapes must survive the field splitter byte-for-byte:
    /// drive letters, UNC roots, backslashes and quoted paths with
    /// spaces. PowerShell-style backtick escapes are NOT introduced —
    /// `\` is a plain path separator here.
    #[cfg(windows)]
    #[test]
    fn windows_paths_survive_field_splitting() {
        assert_eq!(
            split_fields(r"file push C:\Users\x\a.txt C:\out dir\f.bin").unwrap(),
            vec!["file", "push", r"C:\Users\x\a.txt", r"C:\out", r"dir\f.bin"],
            "unquoted windows paths keep their backslashes"
        );
        assert_eq!(
            split_fields(r#"file push "C:\out dir\f.bin" D:\b.txt"#).unwrap(),
            vec!["file", "push", r"C:\out dir\f.bin", r"D:\b.txt"],
            "double-quoted paths keep spaces and backslashes"
        );
        assert_eq!(
            split_fields(r"file push \\server\share\f.bin E:\y.bin").unwrap(),
            vec!["file", "push", r"\\server\share\f.bin", r"E:\y.bin"],
            "UNC roots stay intact"
        );
        let statements = split_statements(r"enter 1; ssh u@h:2222 80 key:C:\Users\k\id; exit");
        assert_eq!(
            statements,
            vec!["enter 1", r"ssh u@h:2222 80 key:C:\Users\k\id", "exit"],
            "statements containing windows paths split on ; untouched"
        );
        assert_eq!(
            split_fields(r"ssh u@h:2222 80 key:C:\Users\k\id").unwrap(),
            vec!["ssh", "u@h:2222", "80", r"key:C:\Users\k\id"],
            "the ssh key path keeps its backslashes"
        );
    }
}
