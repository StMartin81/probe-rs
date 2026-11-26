use std::io::Write;

use probe_rs_rpc::Key;
use probe_rs_rpc_client::{RpcClient, SessionInterface};
use tempfile::NamedTempFile;

use std::sync::Arc;

use crate::rpc::functions::{HostFiles, ProbeAccess, RpcApp};
use crate::rpc::probe_broker::ProbeBroker;

#[tokio::test]
async fn local_resolve_upload_tracks_content_changes() {
    let (_server, tx, rx) = RpcApp::create_server(
        16,
        ProbeAccess::All,
        Arc::new(ProbeBroker::new()),
        HostFiles::Allow,
    );
    let client = RpcClient::new_local_from_wire(tx, rx);

    let mut file = NamedTempFile::new().unwrap();
    write!(file, "v1").unwrap();
    let path = file.path().to_path_buf();

    let first = client.resolve_upload(&path).await.unwrap();
    write!(file, "v2").unwrap();
    let second = client.resolve_upload(&path).await.unwrap();

    assert_ne!(first.content_hash, second.content_hash);
    assert_eq!(first.remote_path, second.remote_path);
}

#[tokio::test]
async fn local_prepare_debug_info_update_uploads_a_snapshot() {
    let (server, tx, rx) = RpcApp::create_server(
        16,
        ProbeAccess::All,
        Arc::new(ProbeBroker::new()),
        HostFiles::Deny,
    );
    let handle = tokio::spawn(async move { server.run().await });
    let session = SessionInterface::new(RpcClient::new_local_from_wire(tx, rx), Key::new());

    let bytes = include_bytes!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../probe-rs-debug/tests/debug-unwind-tests/RP2040_full_unwind.elf"
    ));
    let mut file = NamedTempFile::new().unwrap();
    file.write_all(bytes).unwrap();
    let upload = session
        .prepare_debug_info_update(file.path())
        .await
        .unwrap();
    drop(file);
    let path = serde_json::to_value(upload.server_path()).unwrap();
    assert_eq!(std::fs::read(path.as_str().unwrap()).unwrap(), bytes);
    session.finish_debug_info_update(true).await.unwrap();

    drop(session);
    let _ = handle.await;
}

#[tokio::test]
async fn local_server_schema_matches_the_client() {
    let (server, tx, rx) = RpcApp::create_server(
        16,
        ProbeAccess::All,
        Arc::new(ProbeBroker::new()),
        HostFiles::Allow,
    );
    let handle = tokio::spawn(async move { server.run().await });
    let client = RpcClient::new_local_from_wire(tx, rx);

    client
        .check_compatibility()
        .await
        .expect("the in-process server must match the client schema");

    drop(client);
    let _ = handle.await;
}
