use crate::control::error::ControlError;

const BACKSLASH_ESCAPES: bool = cfg!(unix);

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
