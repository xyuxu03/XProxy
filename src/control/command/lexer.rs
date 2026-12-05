//! Shell-style statement and field splitting for control scripts.

use crate::control::error::ControlError;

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
        if ch == '\\' && quote != Some('\'') {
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
        if ch == '\\' && quote != Some('\'') {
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
            split_fields(r#"label "a b" c\ d"#).unwrap(),
            vec!["label", "a b", "c d"]
        );
    }
}
