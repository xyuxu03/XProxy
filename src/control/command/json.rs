//! JSONL argument-object mapping onto the command model.

use serde_json::Value;

use crate::control::error::ControlError;

use super::model::Command;
use super::text::{parse_fields, parse_listen, parse_node};

impl Command {
    /// Build a command from a JSONL `cmd` string and its `args` value.
    ///
    /// `args` may be an object (the documented form), an array of positional
    /// strings, a scalar, or `null`.
    pub fn from_json(cmd: &str, args: &Value) -> Result<Command, ControlError> {
        let name = cmd.split_whitespace().collect::<Vec<_>>().join(" ");
        if name == "exec" {
            return exec_from_json(args);
        }
        if name == "proxy socks" && args.as_object().is_some_and(|map| !map.is_empty()) {
            let listen = match args.get("listen") {
                Some(Value::String(raw)) => parse_listen(raw)?,
                _ => {
                    let port = json_field(args, &["port"]).ok_or_else(|| {
                        ControlError::usage("proxy socks requires \"listen\" or \"port\"")
                    })?;
                    parse_listen(&port)?
                }
            };
            let node = match json_field(args, &["edge"]) {
                Some(raw) => Some(parse_node(&raw)?),
                None => None,
            };
            return Ok(Command::ProxySocks { listen, node });
        }

        let mut fields: Vec<String> = name.split(' ').map(str::to_string).collect();
        fields.extend(json_positional(&name, args)?);
        parse_fields(&fields)
    }
}

fn exec_from_json(args: &Value) -> Result<Command, ControlError> {
    match args {
        Value::String(command) => exec_snippet(command),
        Value::Array(items) => {
            if items.is_empty() {
                return Err(exec_usage());
            }
            let mut command = String::new();
            for (index, item) in items.iter().enumerate() {
                let argument = match item {
                    Value::String(value) => value.clone(),
                    Value::Number(value) => value.to_string(),
                    _ => {
                        return Err(ControlError::usage(
                            "exec argv entries must be strings or numbers",
                        ))
                    }
                };
                if index > 0 {
                    command.push(' ');
                }
                command.push_str(&shell_quote(&argument));
            }
            Ok(Command::Exec { command })
        }
        Value::Object(map) => {
            if map.is_empty() {
                return Err(exec_usage());
            }
            match map.get("command") {
                Some(Value::String(command)) => exec_snippet(command),
                Some(_) => Err(ControlError::usage("exec \"command\" must be a string")),
                None => Err(ControlError::usage("exec requires \"command\"")),
            }
        }
        Value::Null => Err(exec_usage()),
        _ => Err(ControlError::usage(
            "exec args must be a string, array or object",
        )),
    }
}

fn exec_snippet(command: &str) -> Result<Command, ControlError> {
    if command.trim().is_empty() {
        return Err(exec_usage());
    }
    Ok(Command::Exec {
        command: command.to_string(),
    })
}

fn exec_usage() -> ControlError {
    ControlError::usage(
        "exec requires a command; interactive shell is not implemented, use `exec <command...>`",
    )
}

/// Quote one argv entry so `/bin/sh -c` receives it exactly.
fn shell_quote(argument: &str) -> String {
    let mut quoted = String::with_capacity(argument.len() + 2);
    quoted.push('\'');
    for character in argument.chars() {
        if character == '\'' {
            quoted.push_str("'\\''");
        } else {
            quoted.push(character);
        }
    }
    quoted.push('\'');
    quoted
}

fn json_positional(cmd: &str, args: &Value) -> Result<Vec<String>, ControlError> {
    match args {
        Value::Null => Ok(Vec::new()),
        Value::String(raw) => Ok(vec![raw.clone()]),
        Value::Array(items) => items
            .iter()
            .map(|item| match item {
                Value::String(s) => Ok(s.clone()),
                Value::Number(n) => Ok(n.to_string()),
                _ => Err(ControlError::usage(
                    "positional args must be strings or numbers",
                )),
            })
            .collect(),
        Value::Object(map) if map.is_empty() => Ok(Vec::new()),
        Value::Object(_) => Ok(object_positional(cmd, args)?),
        _ => Err(ControlError::usage(
            "args must be an object, array or string",
        )),
    }
}

fn object_positional(cmd: &str, args: &Value) -> Result<Vec<String>, ControlError> {
    let mut out = Vec::new();
    let required = |keys: &[&str]| -> Result<String, ControlError> {
        json_field(args, keys).ok_or_else(|| {
            ControlError::usage(format!(
                "{cmd} requires {:?}",
                keys.first().copied().unwrap_or("argument")
            ))
        })
    };

    match cmd {
        "wait" => {
            if let Some(count) = json_field(args, &["count"]) {
                out.push(count);
            }
            if let Some(timeout) = json_field(args, &["timeout_seconds", "timeout"]) {
                out.push(timeout);
            }
        }
        "enter" => out.push(required(&["edge", "id"])?),
        "label" => {
            if args.get("clear").and_then(Value::as_bool).unwrap_or(false) {
                out.push("--clear".to_string());
            } else if let Some(label) = json_field(args, &["label", "description"]) {
                out.push(label);
            }
        }
        "bind" => out.push(required(&["port"])?),
        "dial" => {
            out.push(required(&["host", "ip"])?);
            out.push(required(&["port"])?);
        }
        "ssh" => {
            let user = json_field(args, &["user"]).unwrap_or_default();
            let host = required(&["host"])?;
            let port = json_field(args, &["port", "ssh_port"]).unwrap_or_else(|| "22".to_string());
            let target = if user.is_empty() {
                format!("{host}:{port}")
            } else {
                format!("{user}@{host}:{port}")
            };
            out.push(target);
            out.push(required(&["dport"])?);
            if let Some(secret) = json_field(args, &["auth", "password"]) {
                out.push(secret);
            } else if let Some(key) = json_field(args, &["key"]) {
                out.push(format!("key:{key}"));
            }
        }
        "file push" => {
            out.push(required(&["local"])?);
            out.push(required(&["remote"])?);
        }
        "file pull" => {
            out.push(required(&["remote"])?);
            out.push(required(&["local"])?);
        }
        "forward local" => {
            out.push(required(&["rhost"])?);
            out.push(required(&["rport"])?);
            out.push(required(&["lport"])?);
        }
        "forward remote" => {
            out.push(required(&["lhost"])?);
            out.push(required(&["lport"])?);
            out.push(required(&["rport"])?);
        }
        "tunnel close" => out.push(required(&["id", "tunnel_id"])?),
        _ => {
            if !args.as_object().map(|m| m.is_empty()).unwrap_or(true) {
                return Err(ControlError::usage(format!(
                    "{cmd} takes no arguments in this protocol version"
                )));
            }
        }
    }
    Ok(out)
}

fn json_field(args: &Value, keys: &[&str]) -> Option<String> {
    let map = args.as_object()?;
    for key in keys {
        if let Some(value) = map.get(*key) {
            return match value {
                Value::String(s) => Some(s.clone()),
                Value::Number(n) => Some(n.to_string()),
                Value::Bool(b) => Some(b.to_string()),
                _ => None,
            };
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::control::command::model::NodeRef;

    #[test]
    fn json_objects_map_to_positionals() {
        let cmd = Command::from_json(
            "forward local",
            &serde_json::json!({"rhost": "10.0.0.5", "rport": 80, "lport": 18080}),
        )
        .unwrap();
        assert_eq!(
            cmd,
            Command::ForwardLocal {
                rhost: "10.0.0.5".parse().unwrap(),
                rport: 80,
                lport: 18080
            }
        );

        let cmd = Command::from_json(
            "proxy socks",
            &serde_json::json!({"listen": "127.0.0.1:1080", "edge": 2}),
        )
        .unwrap();
        assert_eq!(
            cmd,
            Command::ProxySocks {
                listen: "127.0.0.1:1080".parse().unwrap(),
                node: Some(NodeRef::Number(2))
            }
        );
    }

    #[test]
    fn json_arrays_and_strings() {
        assert_eq!(
            Command::from_json("enter", &serde_json::json!(["2"])).unwrap(),
            Command::Enter {
                node: NodeRef::Number(2)
            }
        );
        assert_eq!(
            Command::from_json("bind", &serde_json::json!("8080")).unwrap(),
            Command::Bind { port: 8080 }
        );
        assert_eq!(
            Command::from_json("proxy socks", &serde_json::json!(["1080"])).unwrap(),
            Command::ProxySocks {
                listen: "127.0.0.1:1080".parse().unwrap(),
                node: None
            }
        );
    }

    #[test]
    fn json_exec_forms_preserve_snippets_and_quote_argv() {
        let string = Command::from_json("exec", &serde_json::json!("printf \"a b\"")).unwrap();
        assert_eq!(
            string,
            Command::Exec {
                command: "printf \"a b\"".into()
            }
        );

        let object =
            Command::from_json("exec", &serde_json::json!({"command": "printf '%s' 'a b'"}))
                .unwrap();
        assert_eq!(
            object,
            Command::Exec {
                command: "printf '%s' 'a b'".into()
            }
        );

        // JSON argv lists keep the frozen POSIX quoting contract: every
        // element is single-quoted for `/bin/sh -c`, regardless of which
        // platform parses the request. Re-quoting for another shell
        // (cmd.exe) cannot be decided at parse time — the executing
        // edge's platform is a wire-level property — so this round
        // leaves the frozen contract exactly as it is rather than
        // silently changing its meaning.
        let argv = Command::from_json("exec", &serde_json::json!(["printf", "%s", "a b"])).unwrap();
        assert_eq!(
            argv,
            Command::Exec {
                command: "'printf' '%s' 'a b'".into()
            }
        );

        for args in [
            serde_json::json!(null),
            serde_json::json!({}),
            serde_json::json!([]),
            serde_json::json!({"command": 1}),
            serde_json::json!([true]),
        ] {
            assert!(Command::from_json("exec", &args).is_err());
        }
    }

    /// The preserved snippets and the POSIX-quoted argv form must survive
    /// a real `/bin/sh -c` round trip (Unix shell semantics).
    #[cfg(unix)]
    #[test]
    fn json_exec_snippets_execute_via_bin_sh() {
        let string = Command::from_json("exec", &serde_json::json!("printf \"a b\"")).unwrap();
        assert_eq!(run_shell(&exec_command(string)), "a b");

        let object =
            Command::from_json("exec", &serde_json::json!({"command": "printf '%s' 'a b'"}))
                .unwrap();
        assert_eq!(run_shell(&exec_command(object)), "a b");

        let argv = Command::from_json("exec", &serde_json::json!(["printf", "%s", "a b"])).unwrap();
        assert_eq!(run_shell(&exec_command(argv)), "a b");

        let argv_single =
            Command::from_json("exec", &serde_json::json!(["printf", "%s", "it's"])).unwrap();
        assert_eq!(run_shell(&exec_command(argv_single)), "it's");

        let argv_meta =
            Command::from_json("exec", &serde_json::json!(["printf", "%s", "a;b|c$d&&e"])).unwrap();
        assert_eq!(run_shell(&exec_command(argv_meta)), "a;b|c$d&&e");
    }

    #[cfg(unix)]
    fn exec_command(command: Command) -> String {
        match command {
            Command::Exec { command } => command,
            other => panic!("expected exec command, got {other:?}"),
        }
    }

    #[cfg(unix)]
    fn run_shell(command: &str) -> String {
        let output = std::process::Command::new("/bin/sh")
            .arg("-c")
            .arg(command)
            .output()
            .expect("run /bin/sh");
        assert!(
            output.status.success(),
            "shell failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        String::from_utf8(output.stdout).expect("shell stdout is UTF-8")
    }
}
