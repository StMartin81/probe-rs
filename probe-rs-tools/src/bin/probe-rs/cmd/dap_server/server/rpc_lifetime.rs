//! Per-DAP-client RPC connection lifetime.
//!
//! TCP multi-session mode creates one RPC connection (local in-process server
//! or remote websocket client) for each accepted DAP client. Dropping the
//! connection tears down all connection-scoped server state: sessions, debug
//! state, RTT clients, flash loaders, temp files, and the client upload cache.

#[cfg(feature = "remote")]
use anyhow::Context;
use anyhow::Result;
use std::sync::Arc;
use tokio::task::JoinHandle;

use crate::rpc::functions::{HostFiles, ProbeAccess, RpcApp};
use crate::rpc::probe_broker::ProbeBroker;
use crate::util::probe_config::ProbeConfigs;
#[cfg(feature = "remote")]
use probe_rs_rpc_client::connect;
use probe_rs_rpc_client::{RemoteParams, RpcClient};

/// Owns one RPC client and, for local mode, the in-process server task backing
/// it. Drop or [`close`](Self::close) to release connection-scoped state.
pub(crate) struct DapRpcConnection {
    client: Option<RpcClient>,
    local_server: Option<JoinHandle<()>>,
}

impl DapRpcConnection {
    /// Open a fresh RPC connection for one DAP client session.
    pub(crate) async fn open(
        #[cfg_attr(not(feature = "remote"), expect(unused))] remote: &RemoteParams,
        probe_configs: &ProbeConfigs,
    ) -> Result<Self> {
        #[cfg(feature = "remote")]
        if let Some((host, token)) = remote {
            let client = connect(host, token.as_deref(), &crate::util::meta::rpc_user_agent())
                .await
                .context("Failed to connect to remote probe-rs server")?;
            return Ok(Self {
                client: Some(client),
                local_server: None,
            });
        }

        let probe_broker = Arc::new(ProbeBroker::new_with_config(probe_configs.clone()));
        let (local_server, tx, rx) =
            RpcApp::create_server(16, ProbeAccess::All, probe_broker, HostFiles::Allow);
        let handle = tokio::spawn(local_server.run());
        let client = RpcClient::new_local_from_wire(tx, rx);
        Ok(Self {
            client: Some(client),
            local_server: Some(handle),
        })
    }

    pub(crate) fn client(&self) -> &RpcClient {
        #[expect(
            clippy::expect_used,
            reason = "client is only cleared in close(); callers must not use the handle after that"
        )]
        {
            self.client
                .as_ref()
                .expect("DapRpcConnection::client called after close")
        }
    }

    /// Close the RPC connection and wait for a local in-process server to exit.
    pub(crate) async fn close(mut self) {
        if let Some(client) = self.client.take() {
            client.close().await;
        }
        if let Some(handle) = self.local_server.take() {
            let _ = handle.await;
        }
    }
}

/// Run `f` against a fresh RPC connection, ensuring it is torn down on all
/// normal and error exits from `f`.
pub(crate) async fn with_dap_rpc_connection<R>(
    remote: &RemoteParams,
    probe_configs: &ProbeConfigs,
    f: impl AsyncFnOnce(&RpcClient) -> Result<R>,
) -> Result<R> {
    let conn = DapRpcConnection::open(remote, probe_configs).await?;
    let result = f(conn.client()).await;
    conn.close().await;
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cmd::dap_server::test::TestLister;
    use crate::util::common_options::ProbeOptions;
    use probe_rs::architecture::arm::FullyQualifiedApAddress;
    use probe_rs::integration::{FakeProbe, FakeProbeFactory, Operation};
    use probe_rs::probe::DebugProbeInfo;
    use std::path::PathBuf;
    use std::sync::Arc;

    const TEST_CHIP_NAME: &str = "nRF52833_xxAA";

    fn program_binary() -> PathBuf {
        PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../probe-rs-debug/tests/debug-unwind-tests/nRF52833_xxAA_full_unwind.elf")
    }

    fn fake_probe(serial: &str) -> (DebugProbeInfo, FakeProbe) {
        let probe_info = DebugProbeInfo::new(
            "Mock probe",
            0x12,
            0x23,
            Some(serial.to_owned()),
            &FakeProbeFactory,
            None,
            false,
        );
        let fake_probe = FakeProbe::with_mocked_core_and_binary(program_binary().as_path());
        fake_probe.expect_operation(Operation::ReadRawApRegister {
            ap: FullyQualifiedApAddress::v1_with_default_dp(1),
            address: 0xC,
            result: 1,
        });
        (probe_info, fake_probe)
    }

    async fn attach_once(client: &RpcClient, serial: &str) -> Result<()> {
        use crate::rpc::functions::probe::convert::from_wire_debug_probe_selector;
        use crate::util::cli::attach_probe;

        let probes = client.list_probes().await?;
        let is_probe = |p: &probe_rs_rpc::probe::DebugProbeEntry| {
            let probe_rs_rpc::probe::ProbeTransport::Usb(usb) = &p.transport else {
                return false;
            };
            usb.serial_number == serial
        };
        anyhow::ensure!(probes.iter().any(is_probe), "probe {serial} not listed");

        let options = ProbeOptions {
            chip: Some(TEST_CHIP_NAME.to_owned()),
            chip_description_path: None,
            protocol: None,
            cycle_power: false,
            non_interactive: true,
            probe: probes
                .into_iter()
                .find(|p| is_probe(p))
                .map(|p| from_wire_debug_probe_selector(p.selector())),
            speed: None,
            connect_under_reset: false,
            allow_erase_all: false,
            attach_timeout: None,
            target_serial: false,
        };

        attach_probe(client, options, None, false).await?;
        Ok(())
    }

    async fn with_test_lister_rpc(
        lister: Arc<TestLister>,
        f: impl AsyncFnOnce(&RpcClient) -> Result<()>,
    ) -> Result<()> {
        let probe_broker = Arc::new(crate::rpc::probe_broker::ProbeBroker::new());
        let (server, tx, rx) = RpcApp::create_server_with_lister(
            16,
            lister as Arc<dyn probe_rs::integration::ProbeLister + Send + Sync>,
            probe_broker,
            HostFiles::Allow,
        );
        let handle = tokio::spawn(async move {
            server.run().await;
        });
        let client = RpcClient::new_local_from_wire(tx, rx);
        let result = f(&client).await;
        drop(client);
        let _ = handle.await;
        result
    }

    #[tokio::test]
    async fn dap_keeps_primary_and_two_supplemental_symbol_images_across_reload() {
        use crate::cmd::dap_server::server::{
            configuration::{CoreConfig, SessionConfig},
            session_data::SessionData,
        };
        use probe_rs_rpc::breakpoints::SourceBreakpointLocation;
        use time::UtcOffset;

        let lister = Arc::new(TestLister::new());
        lister.probes.lock().unwrap().push(fake_probe("multi-elf"));
        let primary = program_binary();
        let dir = tempfile::tempdir().unwrap();
        let supplements = ["RP2040_full_unwind.elf", "stm32u585_hardfault_fp.elf"].map(|name| {
            let path = dir.path().join(name);
            std::fs::copy(primary.with_file_name(name), &path).unwrap();
            path
        });

        with_test_lister_rpc(lister, async |client| {
            let mut config = SessionConfig {
                chip: Some(TEST_CHIP_NAME.into()),
                core_configs: vec![CoreConfig {
                    program_binary: Some(primary.clone()),
                    symbol_files: supplements.to_vec(),
                    ..CoreConfig::default()
                }],
                ..SessionConfig::default()
            };
            let session =
                SessionData::new_rpc_backed(client, &mut config, UtcOffset::UTC, None).await?;
            let addresses = vec![0x25c, 0x10000388, 0x080008b8];
            let initial = session
                .backend
                .resolve_source_locations(addresses.clone())
                .await?;
            let [Some(primary_source), Some(_), Some(_)] = initial.as_slice() else {
                panic!("expected a source location from each image: {initial:?}");
            };
            let matches = session
                .backend
                .resolve_source_breakpoints(vec![SourceBreakpointLocation {
                    path: primary_source.path.to_path().display().to_string(),
                    line: 49,
                    column: None,
                }])
                .await?;
            let [Ok(matches)] = matches.as_slice() else {
                panic!("expected a resolved source breakpoint: {matches:?}");
            };
            let resolved_addresses: Vec<_> = matches.iter().map(|bp| bp.address).collect();
            assert!(
                resolved_addresses.starts_with(&[0x272, 0x1000039c]),
                "{resolved_addresses:x?}"
            );

            let rpc = session.backend.session_interface();
            let overlapping = rpc
                .prepare_debug_info_update(&supplements[0])
                .await
                .unwrap_err();
            assert!(
                overlapping.to_string().contains("overlaps"),
                "{overlapping}"
            );
            assert!(rpc.finish_debug_info_update(true).await.is_err());
            assert_eq!(
                session
                    .backend
                    .resolve_source_locations(addresses.clone())
                    .await?,
                initial
            );
            for path in &supplements {
                std::fs::remove_file(path)?;
            }
            let changed = dir.path().join("updated.elf");
            let replacement = primary.with_file_name("nRF52833_xxAA_hardfault_from_usagefault.elf");
            std::fs::copy(&replacement, &changed)?;
            let old = session
                .backend
                .resolve_source_locations(vec![0x17e])
                .await?;
            let snapshot = rpc.prepare_debug_info_update(&changed).await?;
            rpc.finish_debug_info_update(false).await?;
            assert!(rpc.finish_debug_info_update(true).await.is_err());
            assert_eq!(
                session
                    .backend
                    .resolve_source_locations(vec![0x17e])
                    .await?,
                old
            );

            let second_snapshot = rpc.prepare_debug_info_update(&changed).await?;
            rpc.clear_core_debug_state(0).await?;
            assert_eq!(snapshot.server_path(), second_snapshot.server_path());
            std::fs::remove_file(&changed)?;
            // This test uses in-process RPC, so it can also inspect the flash input.
            struct LocalAccess;
            impl probe_rs_rpc::file::FileAccess for LocalAccess {
                fn check(&self, _: &str) -> probe_rs_rpc::RpcResult<()> {
                    Ok(())
                }
            }
            let flash_input = second_snapshot.server_path().checked(&LocalAccess).unwrap();
            assert_eq!(std::fs::read(flash_input)?, std::fs::read(&replacement)?);
            assert_eq!(
                session
                    .backend
                    .resolve_source_locations(vec![0x17e])
                    .await?,
                old
            );
            rpc.finish_debug_info_update(true).await?;
            let actual = session
                .backend
                .resolve_source_locations(vec![0x17e, addresses[1], addresses[2]])
                .await?;
            let expected =
                probe_rs_debug::DebugInfo::from_file(replacement)?.get_source_location(0x17e);
            assert!(expected.is_some());
            assert_ne!(old[0], expected);
            assert_eq!(actual[0], expected);
            assert_eq!(actual[1..], initial[1..]);
            Ok(())
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn rebuild_keeps_unresolved_logical_ids_and_drops_unresolved_repl_breakpoints()
    -> Result<()> {
        use crate::cmd::dap_server::{
            debug_adapter::{dap::adapter::DebugAdapter, protocol::DapAdapter},
            server::{
                configuration::{CoreConfig, SessionConfig},
                session_data::{
                    ActiveBreakpoint, BreakpointType, LogicalSourceBreakpoint, SessionData,
                    SourceLocationScope,
                },
            },
        };
        use probe_rs_debug::{SourceLocation, TypedPath};
        use probe_rs_rpc::breakpoints::SourceBreakpointLocation;

        let lister = Arc::new(TestLister::new());
        lister.probes.lock().unwrap().push(fake_probe("source-bp"));
        with_test_lister_rpc(lister, async |client| {
            let mut config = SessionConfig {
                chip: Some(TEST_CHIP_NAME.to_owned()),
                remote_server_mode: true,
                core_configs: vec![CoreConfig {
                    program_binary: Some(program_binary()),
                    ..CoreConfig::default()
                }],
                ..SessionConfig::default()
            };
            let mut session =
                SessionData::new_rpc_backed(client, &mut config, time::UtcOffset::UTC, None)
                    .await?;
            let mut adapter = DebugAdapter::new(DapAdapter::new(std::io::empty(), std::io::sink()));
            // The fake probe has no breakpoint comparators. Seed the prior image's
            // cached addresses; the rebuilt image has neither source location.
            let address = 0x272;
            let cleared_path = "old.rs";
            let pending = |id, path: &str| LogicalSourceBreakpoint {
                id,
                source: Default::default(),
                requested: SourceBreakpointLocation {
                    path: path.into(),
                    line: 49,
                    column: Some(1),
                },
                addresses: vec![address],
            };
            let core = session.core_data_mut(0)?;
            core.source_breakpoints = vec![pending(7, cleared_path), pending(8, "missing.rs")];
            core.breakpoints.push(ActiveBreakpoint {
                address,
                breakpoint_type: BreakpointType::SourceBreakpoint {
                    source: Default::default(),
                    location: SourceLocationScope::Specific(SourceLocation {
                        path: TypedPath::derive("missing-repl.rs").to_path_buf(),
                        line: Some(49),
                        column: None,
                        address: Some(address),
                    }),
                },
            });
            let halted = probe_rs::CoreStatus::Halted(probe_rs::HaltReason::Breakpoint(
                probe_rs::BreakpointCause::Hardware,
            ));
            assert_eq!(
                core.hit_source_breakpoint_ids(halted, Some(address)),
                Some(vec![7, 8])
            );
            session
                .replace_source_breakpoints(0, Some(cleared_path), vec![], &adapter)
                .await?;
            assert_eq!(
                session
                    .core_data(0)?
                    .hit_source_breakpoint_ids(halted, Some(address)),
                Some(vec![8]),
            );

            session.recompute_breakpoints(0, &mut adapter).await?;
            let core = session.core_data(0)?;
            assert!(core.breakpoints.is_empty());
            assert_eq!(core.hit_source_breakpoint_ids(halted, Some(address)), None);
            let [unresolved] = core.source_breakpoints.as_slice() else {
                panic!("expected one unresolved logical source breakpoint");
            };
            assert_eq!(unresolved.id, 8);
            assert!(unresolved.addresses.is_empty());
            Ok(())
        })
        .await
    }

    #[tokio::test]
    async fn sequential_dap_rpc_connections_are_distinct() {
        let lister = Arc::new(TestLister::new());
        lister.probes.lock().unwrap().push(fake_probe("serial-a"));

        with_test_lister_rpc(lister.clone(), async |client| {
            attach_once(client, "serial-a").await
        })
        .await
        .unwrap();

        lister.probes.lock().unwrap().push(fake_probe("serial-b"));

        with_test_lister_rpc(lister, async |client| attach_once(client, "serial-b").await)
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn per_connection_rpc_releases_session_before_next_client() {
        let lister = Arc::new(TestLister::new());

        with_test_lister_rpc(lister.clone(), async |client| {
            lister.probes.lock().unwrap().push(fake_probe("first"));
            attach_once(client, "first").await
        })
        .await
        .unwrap();

        with_test_lister_rpc(lister.clone(), async |client| {
            lister.probes.lock().unwrap().push(fake_probe("second"));
            attach_once(client, "second").await
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn with_dap_rpc_connection_clears_upload_cache_between_clients() {
        use std::io::Write;
        use tempfile::NamedTempFile;

        let mut file = NamedTempFile::new().unwrap();
        write!(file, "payload").unwrap();
        let path = file.path().to_path_buf();

        let local_remote: RemoteParams = None;

        let first_hash =
            with_dap_rpc_connection(&local_remote, &ProbeConfigs::default(), async |client| {
                let resolved = client.resolve_upload(&path).await?;
                Ok(resolved.content_hash)
            })
            .await
            .unwrap();

        let second_hash =
            with_dap_rpc_connection(&local_remote, &ProbeConfigs::default(), async |client| {
                let resolved = client.resolve_upload(&path).await?;
                Ok(resolved.content_hash)
            })
            .await
            .unwrap();

        assert_eq!(first_hash, second_hash);
    }
}
