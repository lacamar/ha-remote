use std::io::{BufRead, BufReader, Read, Write};
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::process::exit;
use std::time::Duration;

use serde_json::{Value, json};

fn main() {
    let stage = std::env::args().nth(1).unwrap_or_else(|| "finish".into());
    let typed = stage == "finish" && {
        let mut input = Vec::new();
        let _ = std::io::stdin().read_to_end(&mut input);
        input.iter().any(|&b| b != 0 && b != b'\n')
    };
    let env = |k| std::env::var(k).ok();
    let req = json!({"type": "auth", "stage": stage, "typed": typed, "service": env("PAM_SERVICE"),
                     "user": env("PAM_USER"), "rhost": env("PAM_RHOST").unwrap_or_default()});
    exit(ask(
        Path::new(ha_remote::AUTH_SOCKET),
        Duration::from_secs(300),
        &stage,
        &req,
    ))
}

fn ask(socket: &Path, timeout: Duration, stage: &str, req: &Value) -> i32 {
    exchange(socket, timeout, stage, req).unwrap_or(1)
}

fn exchange(socket: &Path, timeout: Duration, stage: &str, req: &Value) -> std::io::Result<i32> {
    let mut s = UnixStream::connect(socket)?;
    s.set_read_timeout(Some(timeout))?;
    s.set_write_timeout(Some(timeout))?;
    s.write_all(format!("{req}\n").as_bytes())?;
    for line in BufReader::new(s).lines() {
        let reply: Value = serde_json::from_str(&line?)?;
        if reply["asking"] == true {
            println!(
                "{}",
                if stage == "start" {
                    "Approve on your phone, or enter the password."
                } else {
                    "Approve on your phone."
                }
            );
        } else if let Some(ok) = reply.get("ok") {
            return Ok(if ok.as_bool() == Some(true) { 0 } else { 1 });
        }
    }
    Ok(1)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::net::UnixListener;
    use std::path::PathBuf;
    use std::thread;

    fn serve(name: &str, reply: &'static [u8], hold: bool) -> PathBuf {
        let path =
            std::env::temp_dir().join(format!("pam-helper-{}-{name}.sock", std::process::id()));
        let _ = std::fs::remove_file(&path);
        let listener = UnixListener::bind(&path).unwrap();
        thread::spawn(move || {
            let (mut s, _) = listener.accept().unwrap();
            let mut line = String::new();
            BufReader::new(&s).read_line(&mut line).unwrap();
            s.write_all(reply).unwrap();
            if hold {
                thread::sleep(Duration::from_secs(2));
            }
        });
        path
    }

    #[test]
    fn fails_closed_unless_daemon_approves() {
        let timeout = Duration::from_millis(200);
        let missing = std::env::temp_dir().join("pam-helper-missing.sock");
        for service in ["sudo", "polkit-1"] {
            for stage in ["start", "finish"] {
                let req = json!({"type": "auth", "stage": stage, "service": service});
                let code = |name: &str, reply: &'static [u8], hold: bool| {
                    ask(
                        &serve(&format!("{service}-{stage}-{name}"), reply, hold),
                        timeout,
                        stage,
                        &req,
                    )
                };
                assert_eq!(ask(&missing, timeout, stage, &req), 1);
                assert_eq!(code("closed", b"", false), 1);
                assert_eq!(code("asked-closed", b"{\"asking\": true}\n", false), 1);
                assert_eq!(code("silent", b"", true), 1);
                assert_eq!(code("asked-silent", b"{\"asking\": true}\n", true), 1);
                assert_eq!(code("garbage", b"not json\n", false), 1);
                assert_eq!(code("truncated", b"{\"ok\": tr", false), 1);
                assert_eq!(code("string", b"{\"ok\": \"true\"}\n", false), 1);
                assert_eq!(code("null", b"{\"ok\": null}\n", false), 1);
                assert_eq!(code("denied", b"{\"ok\": false}\n", false), 1);
                assert_eq!(code("approved", b"{\"ok\": true}\n", false), 0);
            }
        }
    }
}
