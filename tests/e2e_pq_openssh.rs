//! End-to-end post-quantum runs against real OpenSSH, in both directions.
//!
//! Everything is throwaway: each test listens on 127.0.0.1 only, on a free port, and every
//! host key and user key is generated fresh by `ssh-keygen` for that run, then deleted with
//! the temp directory. No key from the repo or from the user's ~/.ssh is used.
//!
//! - ayssh client -> OpenSSH sshd: mlkem768x25519-sha256 kex, ssh-mldsa44-ed25519 host key,
//!   ssh-mldsa44-ed25519 user key, then `exec`.
//! - OpenSSH ssh -> ayssh server (`serve_connection`): mlkem768x25519-sha256 kex,
//!   ssh-mldsa44-ed25519 host key checked against a pinned known_hosts entry,
//!   ssh-mldsa44-ed25519 user key, then `exec`.
//!
//! Negative runs (a user key that is not authorized, a wrong pinned host key) show that the
//! positive runs passed because the credentials were checked, not skipped.
//!
//! mlkem768x25519 is in every OpenSSH since 10.0, so a missing one fails the test. The
//! ML-DSA key types are not in an OpenSSH release yet: without them the tests print
//! SKIPPED and pass. To use a newer build, point AYSSH_SSHD, AYSSH_SSH and AYSSH_SSH_KEYGEN
//! at it:
//!
//!   AYSSH_SSHD=$O/sbin/sshd AYSSH_SSH=$O/bin/ssh AYSSH_SSH_KEYGEN=$O/bin/ssh-keygen \
//!   cargo test --test e2e_pq_openssh

use async_trait::async_trait;
use ayssh::error::SshError;
use ayssh::server::{serve_connection, HostKeyPair, ServerHandler};
use base64::Engine;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::Duration;

const KEX: &str = "mlkem768x25519-sha256";
const PQ_KEY: &str = "ssh-mldsa44-ed25519";

fn tool(env: &str, default: &str) -> String {
    std::env::var(env).unwrap_or_else(|_| default.to_string())
}

/// True when the OpenSSH tools can run the PQ tests. No OpenSSH at all skips, like the
/// other interop tests; an OpenSSH without mlkem768x25519 fails (every release since 10.0
/// has it); one without ML-DSA keys skips with a SKIPPED line.
fn openssh_pq_available() -> bool {
    let missing = |what: String| {
        eprintln!("SKIPPED: {}", what);
        false
    };
    let ssh = tool("AYSSH_SSH", "ssh");
    let query = |what: &str| {
        Command::new(&ssh).args(["-Q", what]).output()
            .map(|o| String::from_utf8_lossy(&o.stdout).lines().map(str::to_string).collect::<Vec<_>>())
            .unwrap_or_default()
    };
    if Command::new(&ssh).arg("-V").output().is_err() {
        return missing(format!("{} not found (install OpenSSH or set AYSSH_SSH)", ssh));
    }
    assert!(query("kex").iter().any(|l| l == KEX),
        "{} does not offer {}, which every OpenSSH since 10.0 has", ssh, KEX);
    if !query("key").iter().any(|l| l == PQ_KEY) {
        return missing(format!("{} does not support {}", ssh, PQ_KEY));
    }
    if !Path::new(&tool("AYSSH_SSHD", "/usr/sbin/sshd")).exists() {
        return missing("sshd not found (install OpenSSH or set AYSSH_SSHD)".to_string());
    }
    true
}

fn keygen(path: &Path, key_type: &str) {
    let status = Command::new(tool("AYSSH_SSH_KEYGEN", "ssh-keygen"))
        .args(["-q", "-t", key_type, "-N", "", "-C", "e2e-throwaway", "-f"])
        .arg(path)
        .status()
        .expect("run ssh-keygen");
    assert!(status.success(), "ssh-keygen -t {} failed", key_type);
}

fn pub_line(key: &Path) -> String {
    std::fs::read_to_string(key.with_extension("pub")).unwrap().trim().to_string()
}

fn free_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port()
}

fn current_user() -> String {
    std::env::var("USER").or_else(|_| std::env::var("LOGNAME")).expect("USER or LOGNAME")
}

/// A throwaway OpenSSH sshd on 127.0.0.1 that offers only the PQ kex and host key and
/// accepts only `authorized` as a user key. Killed on drop.
struct ThrowawaySshd {
    child: std::process::Child,
    port: u16,
    _dir: tempfile::TempDir,
}

impl ThrowawaySshd {
    fn start(dir: tempfile::TempDir, authorized: &Path) -> Self {
        let host_key = dir.path().join("host_key");
        keygen(&host_key, "mldsa44-ed25519");
        let authorized_keys = dir.path().join("authorized_keys");
        std::fs::write(&authorized_keys, pub_line(authorized) + "\n").unwrap();
        let port = free_port();
        let config = dir.path().join("sshd_config");
        std::fs::write(&config, format!(
            "Port {port}\nListenAddress 127.0.0.1\nHostKey {host}\nKexAlgorithms {KEX}\n\
             HostKeyAlgorithms {PQ_KEY}\nPubkeyAcceptedAlgorithms {PQ_KEY}\n\
             AuthorizedKeysFile {ak}\nPubkeyAuthentication yes\nPasswordAuthentication no\n\
             KbdInteractiveAuthentication no\nStrictModes no\nPidFile {pid}\nLogLevel ERROR\n",
            host = host_key.display(), ak = authorized_keys.display(),
            pid = dir.path().join("sshd.pid").display(),
        )).unwrap();
        let child = Command::new(tool("AYSSH_SSHD", "/usr/sbin/sshd"))
            .args(["-D", "-e", "-f"]).arg(&config)
            .stderr(Stdio::null())
            .spawn().expect("spawn sshd");
        let start = std::time::Instant::now();
        while std::net::TcpStream::connect(("127.0.0.1", port)).is_err() {
            assert!(start.elapsed() < Duration::from_secs(10), "sshd did not start");
            std::thread::sleep(Duration::from_millis(50));
        }
        ThrowawaySshd { child, port, _dir: dir }
    }
}

impl Drop for ThrowawaySshd {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

async fn ayssh_exec(port: u16, key: &Path) -> Result<String, SshError> {
    let mut conn = ayssh::SshConnection::builder("127.0.0.1", port)
        .username(&current_user())
        .private_key(std::fs::read(key).unwrap())
        .connect()
        .await?;
    let out = conn.exec("echo E2E-PQ-OK").await;
    let _ = conn.disconnect().await;
    out
}

#[tokio::test]
async fn ayssh_client_to_openssh_sshd_pq_end_to_end() {
    if !openssh_pq_available() { return; }
    let dir = tempfile::tempdir().unwrap();
    let user_key = dir.path().join("user_key");
    keygen(&user_key, "mldsa44-ed25519");
    let sshd = ThrowawaySshd::start(dir, &user_key);

    let out = ayssh_exec(sshd.port, &user_key).await.expect("ayssh -> OpenSSH sshd failed");
    assert!(out.contains("E2E-PQ-OK"), "exec output: {:?}", out);
}

#[tokio::test]
async fn ayssh_client_to_openssh_sshd_rejects_unauthorized_key() {
    if !openssh_pq_available() { return; }
    let dir = tempfile::tempdir().unwrap();
    let authorized = dir.path().join("authorized_user_key");
    keygen(&authorized, "mldsa44-ed25519");
    let other = tempfile::tempdir().unwrap();
    let stranger = other.path().join("stranger_key");
    keygen(&stranger, "mldsa44-ed25519");
    let sshd = ThrowawaySshd::start(dir, &authorized);

    let err = ayssh_exec(sshd.port, &stranger).await
        .expect_err("a key not in authorized_keys must not log in").to_string();
    // The kex and host key went through; only authentication may fail.
    assert!(err.to_lowercase().contains("auth"), "expected an authentication failure, got: {}", err);
}

struct Handler {
    account: String,
    key_blob: Vec<u8>,
}

#[async_trait]
impl ServerHandler for Handler {
    async fn authorize_public_key(&self, username: &str, public_key: &[u8]) -> bool {
        username == self.account && public_key == self.key_blob
    }

    async fn exec(&self, _username: &str, command: &[u8]) -> Result<Option<tokio::process::Command>, SshError> {
        if command != b"e2e" {
            return Ok(None);
        }
        let mut child = tokio::process::Command::new("sh");
        child.args(["-c", "printf 'E2E-PQ-OK\\n'"]);
        Ok(Some(child))
    }
}

/// Runs OpenSSH `ssh` against an ayssh server on 127.0.0.1 with a fresh PQ host key and a
/// fresh PQ user key. `pinned_host_key` is what goes into known_hosts (StrictHostKeyChecking=yes);
/// with `authorize_user_key` false the server authorizes a different fresh key instead.
async fn openssh_to_ayssh(pinned_host_key: Option<&HostKeyPair>, authorize_user_key: bool) -> std::process::Output {
    let dir = tempfile::tempdir().unwrap();
    let user_key: PathBuf = dir.path().join("user_key");
    keygen(&user_key, "mldsa44-ed25519");
    let authorized: PathBuf = if authorize_user_key {
        user_key.clone()
    } else {
        let other = dir.path().join("other_user_key");
        keygen(&other, "mldsa44-ed25519");
        other
    };
    let key_blob = base64::engine::general_purpose::STANDARD
        .decode(pub_line(&authorized).split_whitespace().nth(1).unwrap())
        .unwrap();

    let host_key = HostKeyPair::generate_mldsa44_ed25519();
    assert_eq!(host_key.algorithm_name(), PQ_KEY);
    let pinned = pinned_host_key.unwrap_or(&host_key);

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let known_hosts = dir.path().join("known_hosts");
    std::fs::write(&known_hosts, format!(
        "[127.0.0.1]:{} {} {}\n", port, PQ_KEY,
        base64::engine::general_purpose::STANDARD.encode(pinned.public_key_blob()),
    )).unwrap();

    let handler = Handler { account: "e2e".to_string(), key_blob };
    let server = tokio::spawn(async move {
        let (stream, _) = listener.accept().await?;
        serve_connection(stream, &host_key, &handler).await
    });

    let client = tokio::process::Command::new(tool("AYSSH_SSH", "ssh"))
        .args(["-F", "/dev/null", "-o", "BatchMode=yes", "-o", "IdentitiesOnly=yes",
               "-o", "IdentityAgent=none", "-o", "StrictHostKeyChecking=yes",
               "-o", "LogLevel=ERROR", "-o", "ConnectTimeout=5"])
        .arg("-o").arg(format!("KexAlgorithms={}", KEX))
        .arg("-o").arg(format!("HostKeyAlgorithms={}", PQ_KEY))
        .arg("-o").arg(format!("PubkeyAcceptedAlgorithms={}", PQ_KEY))
        .arg("-o").arg(format!("UserKnownHostsFile={}", known_hosts.display()))
        .arg("-i").arg(&user_key)
        .arg("-p").arg(port.to_string())
        .args(["e2e@127.0.0.1", "e2e"])
        .stdin(Stdio::null())
        .kill_on_drop(true)
        .output();
    let output = tokio::time::timeout(Duration::from_secs(30), client)
        .await.expect("ssh timed out").expect("run ssh");
    server.abort();
    output
}

#[tokio::test]
async fn openssh_client_to_ayssh_server_pq_end_to_end() {
    if !openssh_pq_available() { return; }
    let output = openssh_to_ayssh(None, true).await;
    assert!(
        output.status.success() && String::from_utf8_lossy(&output.stdout).contains("E2E-PQ-OK"),
        "ssh -> ayssh failed: status {:?}, stdout {:?}, stderr {:?}",
        output.status, String::from_utf8_lossy(&output.stdout), String::from_utf8_lossy(&output.stderr)
    );
}

#[tokio::test]
async fn openssh_client_refuses_ayssh_server_with_wrong_pinned_host_key() {
    if !openssh_pq_available() { return; }
    let other_host_key = HostKeyPair::generate_mldsa44_ed25519();
    let output = openssh_to_ayssh(Some(&other_host_key), true).await;
    assert!(!output.status.success(), "ssh must refuse a host key that differs from known_hosts");
    assert!(
        !String::from_utf8_lossy(&output.stdout).contains("E2E-PQ-OK"),
        "nothing may run after a host key mismatch"
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("HOST IDENTIFICATION HAS CHANGED") || stderr.contains("Host key verification failed"),
        "expected a host key failure, got: {}", stderr);
}

#[tokio::test]
async fn ayssh_server_rejects_unauthorized_pq_user_key() {
    if !openssh_pq_available() { return; }
    let output = openssh_to_ayssh(None, false).await;
    assert!(!output.status.success(), "a user key the server did not authorize must not log in");
    assert!(!String::from_utf8_lossy(&output.stdout).contains("E2E-PQ-OK"));
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("Permission denied"), "expected an auth refusal, got: {}", stderr);
}
