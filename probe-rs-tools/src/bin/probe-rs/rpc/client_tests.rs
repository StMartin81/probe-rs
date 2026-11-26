use std::{io::Write, path::PathBuf};

use probe_rs_rpc::{Key, breakpoints::SourceBreakpointLocation};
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
async fn coreless_source_lookups_use_the_active_symbol_set() {
    let (server, tx, rx) = RpcApp::create_server(
        16,
        ProbeAccess::All,
        Arc::new(ProbeBroker::new()),
        HostFiles::Allow,
    );
    let handle = tokio::spawn(async move { server.run().await });
    let session = SessionInterface::new(RpcClient::new_local_from_wire(tx, rx), Key::new());
    let fixtures = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../probe-rs-debug/tests/debug-unwind-tests");
    let first = fixtures.join("nRF52833_xxAA_full_unwind.elf");
    let second = fixtures.join("RP2040_full_unwind.elf");
    let addresses = [0x25c, 0x10000388, 0x20000000];

    session.load_debug_info(first.clone()).await.unwrap();
    let sources = session
        .resolve_source_locations(addresses.to_vec())
        .await
        .unwrap();
    let [Some(first_source), None, None] = sources.as_slice() else {
        panic!("expected only the session-wide ELF's address to resolve: {sources:?}");
    };
    let requests = vec![
        SourceBreakpointLocation {
            path: first_source.path.clone(),
            line: 49,
            column: None,
        },
        SourceBreakpointLocation {
            path: "missing.rs".to_owned(),
            line: 49,
            column: None,
        },
    ];

    for scoped in [false, true] {
        if scoped {
            // Use a nonzero owner: no core is passed by any of these lookups.
            session
                .load_symbol_files(1, None, &[first.clone(), second.clone()])
                .await
                .unwrap();
            let sources = session
                .resolve_source_locations(addresses.to_vec())
                .await
                .unwrap();
            let [Some(first), Some(second), None] = sources.as_slice() else {
                panic!("expected both addresses to resolve in the owning core's set: {sources:?}");
            };
            assert_eq!(first, first_source);
            assert_eq!(second.line, Some(47));
        }

        let all = session
            .resolve_breakpoint_locations(requests.clone())
            .await
            .unwrap();
        let [resolved, missing] = all.as_slice() else {
            panic!("expected a result per source breakpoint: {all:?}");
        };
        let expected = if scoped {
            &[0x272, 0x1000039c][..]
        } else {
            &[0x272]
        };
        assert_eq!(
            resolved
                .breakpoints
                .iter()
                .map(|bp| bp.address)
                .collect::<Vec<_>>(),
            expected
        );
        assert!(resolved.error.is_none());
        assert!(missing.breakpoints.is_empty());
        assert!(missing.error.is_some());

        let legacy = session
            .resolve_source_breakpoints(requests.clone())
            .await
            .unwrap();
        let [resolved, unresolved] = legacy.as_slice() else {
            panic!("expected a result per source breakpoint: {legacy:?}");
        };
        assert_eq!(resolved.breakpoint.as_ref().unwrap().address, expected[0]);
        assert!(resolved.error.is_none());
        assert!(unresolved.breakpoint.is_none());
        assert_eq!(unresolved.error, missing.error);
    }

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
