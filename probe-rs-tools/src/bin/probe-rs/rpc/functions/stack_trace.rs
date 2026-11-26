use postcard_rpc::header::VarHeader;
use probe_rs::{Core, CoreInterface, CoreType, Error};
use probe_rs_debug::{
    DebugInfo, DebugInfoSet, DebugRegisters, StackFrame, exception_handler_for_core,
};
use probe_rs_rpc::stack_trace::{
    LoadDebugInfoRequest, LoadDebugInfoResponse, RichStackTrace, RichStackTraceFrame,
    RichStackTraces, SourceLocation, StackTrace, StackTraceFrame, StackTraces,
    TakeRichStackTraceRequest, TakeRichStackTraceResponse, TakeStackTraceRequest,
    TakeStackTraceResponse, WireDebugRegister,
};

use crate::rpc::functions::{RpcContext, convert::lift};

/// Eagerly load and cache the authoritative server-side [`DebugInfoSet`] for a
/// session, keyed by `sessid`, so consumers can resolve source locations
/// before the first halt.
///
/// A subsequent call replaces the cached DWARF and invalidates stack and
/// variable state derived from the previous binary. Parsing completes before
/// the existing state is changed, so a failed reload leaves it intact.
pub async fn load_debug_info(
    ctx: &mut RpcContext,
    _header: VarHeader,
    request: LoadDebugInfoRequest,
) -> LoadDebugInfoResponse {
    let path = request.path.checked(ctx)?;
    let debug_info = DebugInfo::from_file(path).map_err(|e| e.to_string())?;
    ctx.with_server_debug_state_mut(request.sessid, |state| {
        state.replace_debug_info(DebugInfoSet::single(debug_info));
    })
    .await;
    Ok(())
}

fn unwind_core(
    core: &mut Core<'_>,
    core_type: CoreType,
    debug_info: Option<&DebugInfoSet>,
    stack_frame_limit: usize,
) -> Result<Vec<StackFrame>, Error> {
    let registers = DebugRegisters::from_core(core);
    let exception_handler = exception_handler_for_core(core_type);
    let instruction_set = core.instruction_set().ok();
    let empty = DebugInfo::empty(core.endianness()?);
    // Without DWARF for a PC, the fallback unwinder can still use the core's registers.
    empty.unwind_with(
        core,
        registers,
        exception_handler.as_ref(),
        instruction_set,
        stack_frame_limit,
        |pc| {
            debug_info
                .and_then(|set| set.at_address(pc))
                .unwrap_or(&empty)
        },
    )
}

async fn unwind_all_cores(
    ctx: &mut RpcContext,
    request: &TakeStackTraceRequest,
) -> probe_rs_rpc::RpcResult<Vec<(u32, Vec<StackTraceFrame>)>> {
    let path = request.path.checked(ctx)?;
    let mut session = ctx.session(request.sessid).await;

    let Some(debug_info) = DebugInfo::from_file(path).ok().map(DebugInfoSet::single) else {
        Err("No debug info found.")?
    };

    lift(session.halted_access(|session| {
        let mut cores = Vec::new();
        for (idx, core_type) in session.list_cores() {
            let mut core = match session.core(idx) {
                Ok(core) => core,
                Err(Error::CoreDisabled(_)) => continue,
                Err(e) => return Err(e),
            };

            let stack_frames = unwind_core(
                &mut core,
                core_type,
                Some(&debug_info),
                request.stack_frame_limit as usize,
            )?;

            let frames: Vec<StackTraceFrame> = stack_frames
                .into_iter()
                .map(convert::to_wire_stack_trace_frame)
                .collect();
            cores.push((idx as u32, frames));
        }
        Ok(cores)
    }))
}

pub async fn take_stack_trace(
    ctx: &mut RpcContext,
    _header: VarHeader,
    request: TakeStackTraceRequest,
) -> TakeStackTraceResponse {
    let cores = unwind_all_cores(ctx, &request).await?;
    Ok(StackTraces {
        cores: cores
            .into_iter()
            .map(|(core, frames)| StackTrace { core, frames })
            .collect(),
    })
}

/// Like [`take_stack_trace`], but the server owns the per-core
/// `local_variables`/`static_variables` `VariableCache` trees (cached in
/// [`crate::rpc::debug_state::ServerDebugState`], keyed by `sessid`). It
/// returns per-frame register state + metadata plus the server-assigned
/// `id` handles, so an RPC-backed
/// DAP client can resolve `scopes`/`variables` server-side.
///
/// Uses session debug state from [`load_debug_info`] when available. Otherwise,
/// unwinds without symbols; no path upload or fallback DWARF parsing is performed.
pub async fn take_rich_stack_trace(
    ctx: &mut RpcContext,
    _header: VarHeader,
    request: TakeRichStackTraceRequest,
) -> TakeRichStackTraceResponse {
    let debug_info = ctx
        .with_server_debug_state(request.sessid, |state| state.debug_info.clone())
        .await;

    let mut session = ctx.session(request.sessid).await;

    let cores = lift(session.halted_access(|session| {
        let mut cores = Vec::new();
        for (idx, core_type) in session.list_cores() {
            if let Some(requested_core) = request.core
                && idx as u32 != requested_core
            {
                continue;
            }

            let mut core = match session.core(idx) {
                Ok(core) => core,
                Err(Error::CoreDisabled(_)) => continue,
                Err(e) => return Err(e),
            };

            let stack_frames = unwind_core(
                &mut core,
                core_type,
                debug_info.as_deref(),
                request.stack_frame_limit as usize,
            )?;
            let rich_frames = stack_frames
                .iter()
                .map(|f| RichStackTraceFrame {
                    function_name: f.function_name.clone(),
                    program_counter:
                        crate::rpc::functions::core_ops::convert::to_wire_register_value(f.pc),
                    is_inlined: f.is_inlined,
                    location: f
                        .source_location
                        .as_ref()
                        .map(convert::to_wire_source_location),
                    frame_base: f.frame_base,
                    canonical_frame_address: f.canonical_frame_address,
                    registers: f
                        .registers
                        .0
                        .iter()
                        .map(convert::to_wire_debug_register)
                        .collect(),
                    id: i64::from(f.id) as u32,
                })
                .collect();

            cores.push((idx as u32, stack_frames, rich_frames));
        }
        Ok(cores)
    }))?;

    drop(session);

    Ok(ctx
        .with_server_debug_state_mut(request.sessid, |state| {
            let wire_cores: Vec<RichStackTrace> = cores
                .into_iter()
                .map(|(core, frames, rich_frames)| {
                    state.store_core(core as usize, frames);
                    RichStackTrace {
                        core,
                        frames: rich_frames,
                    }
                })
                .collect();
            RichStackTraces { cores: wire_cores }
        })
        .await)
}

pub(crate) mod convert {
    use super::{SourceLocation, StackTraceFrame, WireDebugRegister};
    use crate::rpc::functions::core_ops::convert::{to_wire_register_id, to_wire_register_value};
    use probe_rs_debug::{DebugRegister, StackFrame};

    pub(crate) fn to_wire_source_location(
        location: &probe_rs_debug::SourceLocation,
    ) -> SourceLocation {
        SourceLocation {
            file: location.path.to_path().display().to_string(),
            line: location.line,
            column: location.column.map(|col| match col {
                probe_rs_debug::ColumnType::LeftEdge => 1,
                probe_rs_debug::ColumnType::Column(c) => c,
            }),
        }
    }

    pub(crate) fn to_wire_stack_trace_frame(frame: StackFrame) -> StackTraceFrame {
        to_wire_stack_trace_frame_ref(&frame)
    }

    pub(crate) fn to_wire_stack_trace_frame_ref(frame: &StackFrame) -> StackTraceFrame {
        StackTraceFrame {
            function_name: frame.function_name.clone(),
            program_counter: frame.pc.try_into().unwrap_or(0),
            is_inlined: frame.is_inlined,
            location: frame.source_location.as_ref().map(to_wire_source_location),
        }
    }

    pub(crate) fn to_wire_debug_register(r: &DebugRegister) -> WireDebugRegister {
        WireDebugRegister {
            id: to_wire_register_id(r.core_register.id),
            dwarf_id: r.dwarf_id,
            value: r.value.map(to_wire_register_value),
        }
    }
}
