//! A libraryd process under test.

use std::{
    future::Future,
    net::TcpListener,
    path::{Path, PathBuf},
    process::Stdio,
    time::Duration,
};

use library_client::{Client, Search};
use tokio::{
    process::{Child, Command},
    time::{sleep, timeout},
};

pub const PDF: &[u8] = b"%PDF-1.7\nDocument body has the phrase zebrafish-only.\n%%EOF\n";

// Each test binary compiles this module and uses only some of the fields.
#[allow(dead_code)]
pub struct Library {
    pub root: PathBuf,
    pub url: String,
    pub http: Client,
    pub child: Child,
}

impl Library {
    pub async fn start(dir: &Path, socket: &Path, name: &str) -> Self {
        let addr = TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap();
        let root = dir.join(name);
        let url = format!("http://{addr}");
        let http = Client::new(&url).unwrap();
        let child = Command::new(env!("CARGO_BIN_EXE_libraryd"))
            .arg("--state-dir")
            .arg(&root)
            .args(["serve", "--name", name, "--socket"])
            .arg(socket)
            .args(["--listen", &addr.to_string(), "--reserve-bytes", "0"])
            .env("RUST_LOG", "libraryd=info")
            .stdout(Stdio::null())
            .kill_on_drop(true)
            .spawn()
            .unwrap();
        wait_for("the HTTP listener", || async {
            http.search(&Search::default()).await.ok()
        })
        .await;
        Self {
            root,
            url,
            http,
            child,
        }
    }

    pub async fn writer(&self) -> (Client, String) {
        let token = Command::new(env!("CARGO_BIN_EXE_libraryd"))
            .arg("--state-dir")
            .arg(&self.root)
            .args(["issue", "writer"])
            .output()
            .await
            .unwrap();
        assert!(token.status.success(), "{:?}", token.stderr);
        let token = String::from_utf8(token.stdout).unwrap().trim().to_owned();
        (self.http.clone().with_token(token.clone()), token)
    }
}

pub async fn wait_for<T, F: Future<Output = Option<T>>>(
    what: &str,
    mut check: impl FnMut() -> F,
) -> T {
    timeout(Duration::from_secs(45), async {
        loop {
            if let Some(value) = check().await {
                return value;
            }
            sleep(Duration::from_millis(100)).await;
        }
    })
    .await
    .unwrap_or_else(|_| panic!("timed out waiting for {what}"))
}
