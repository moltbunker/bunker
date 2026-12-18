use std::{
    fs::File,
    os::fd::AsRawFd,
    ptr::{self, NonNull},
    sync::mpsc::{self, RecvTimeoutError},
    thread,
    time::{Duration, Instant},
};
use wasmtime::{
    Config, Engine, OptLevel, ResourceLimiter, Store, Trap,
    component::{Component, Linker},
};

use crate::{
    handler::{Decision, Event, EventKind, Failure, Snapshot},
    output::DecisionView,
    preflight::{HANDLER, MAX_MEMORY, MAX_TABLE},
    validate_agent,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Fault {
    InvalidArtifact,
    InvalidInput,
    Limit,
    Trap,
    Unavailable,
}

#[derive(Clone, Copy, Debug)]
pub struct Limits {
    pub wasm_memory_bytes: u64,
    pub fuel: u64,
    pub wall_ms: u32,
    pub reply_bytes: u32,
    pub state_bytes: u32,
    pub effects_per_event: u32,
}

impl Limits {
    fn check(&self, event: &Event, snapshot: &Snapshot) -> Result<(), Fault> {
        if !(1..=MAX_MEMORY).contains(&self.wasm_memory_bytes)
            || !(1..=1_000_000_000).contains(&self.fuel)
            || !(1..=30_000).contains(&self.wall_ms)
            || self.effects_per_event > 64
            || self.reply_bytes > 1 << 20
            || self.state_bytes > 1 << 20
            || event.payload.len() > 262_144
            || snapshot.data.len() > self.state_bytes as usize
        {
            return Err(Fault::Limit);
        }
        if event.id.is_empty()
            || event.id.len() > 128
            || event.route.len() > 256
            || event.caused_by.is_some() != matches!(event.kind, EventKind::Completion)
            || event
                .caused_by
                .as_ref()
                .is_some_and(|id| id.is_empty() || id.len() > 128)
        {
            return Err(Fault::InvalidInput);
        }
        Ok(())
    }
}

struct Quota {
    memory: usize,
    exceeded: bool,
}

impl Quota {
    fn permit(
        &mut self,
        requested: usize,
        limit: usize,
        maximum: Option<usize>,
    ) -> anyhow::Result<bool> {
        if requested > limit || maximum.is_some_and(|max| requested > max) {
            self.exceeded = true;
            anyhow::bail!("guest resource limit");
        }
        Ok(true)
    }
}

impl ResourceLimiter for Quota {
    fn memory_growing(
        &mut self,
        _: usize,
        desired: usize,
        maximum: Option<usize>,
    ) -> anyhow::Result<bool> {
        self.permit(desired, self.memory, maximum)
    }
    fn table_growing(
        &mut self,
        _: usize,
        desired: usize,
        maximum: Option<usize>,
    ) -> anyhow::Result<bool> {
        self.permit(desired, MAX_TABLE, maximum)
    }
    fn instances(&self) -> usize {
        1
    }
    fn tables(&self) -> usize {
        1
    }
    fn memories(&self) -> usize {
        1
    }
}

/// The engine is private to this component. Independent workloads can never
/// advance its epoch. Invocations share compiled code only, never a Store.
pub struct CompiledAgent {
    component: Component,
}

type Outcome = Result<Result<Decision, Failure>, Fault>;

// One configuration for compiling and for loading. Wasmtime refuses a stored
// form whose version, target or settings differ from this engine.
fn engine() -> Result<Engine, Fault> {
    let mut config = Config::new();
    // Use the Wasmtime interpreter on supported 64-bit little-endian
    // targets. No JIT entitlement or remote machine code is required.
    config.target("pulley64").map_err(|_| Fault::Unavailable)?;
    config
        .wasm_component_model(true)
        .wasm_memory64(false)
        .wasm_multi_memory(false)
        .wasm_relaxed_simd(false)
        .wasm_simd(false)
        .wasm_tail_call(false)
        .wasm_backtrace(false)
        // The one-shot worker has no shared image cache. Copy initial
        // data directly so Linux does not need memfd_create in seccomp.
        .memory_init_cow(false)
        .memory_reservation(MAX_MEMORY)
        .memory_reservation_for_growth(0)
        .max_wasm_stack(256 * 1024)
        .cranelift_nan_canonicalization(true)
        .cranelift_opt_level(OptLevel::None)
        .consume_fuel(true)
        .epoch_interruption(true);
    Engine::new(&config).map_err(|_| Fault::Unavailable)
}

impl CompiledAgent {
    pub fn compile(portable: &[u8]) -> Result<Self, Fault> {
        validate_agent(portable).map_err(|_| Fault::InvalidArtifact)?;
        let component =
            Component::from_binary(&engine()?, portable).map_err(|_| Fault::InvalidArtifact)?;
        Ok(Self { component })
    }

    /// Validate and compile once, for [`Self::load`] in later processes of
    /// this exact build. The result is interpreter bytecode, not machine code.
    pub fn prepare(portable: &[u8]) -> Result<Vec<u8>, Fault> {
        validate_agent(portable).map_err(|_| Fault::InvalidArtifact)?;
        engine()?
            .precompile_component(portable)
            .map_err(|_| Fault::InvalidArtifact)
    }

    /// Map a stored compiled form instead of compiling again.
    ///
    /// # Safety
    ///
    /// `file` must hold bytes that [`Self::prepare`] returned on this machine,
    /// kept where only the daemon can write, and must not change while this
    /// process runs. Wasmtime checks the engine settings but cannot prove
    /// where the bytes came from. Never pass a file that a peer supplied.
    #[allow(unsafe_code)]
    pub unsafe fn load(file: &File) -> Result<Self, Fault> {
        let size = file.metadata().map_err(|_| Fault::Unavailable)?.len();
        let size = usize::try_from(size).map_err(|_| Fault::InvalidArtifact)?;
        if size == 0 {
            return Err(Fault::InvalidArtifact);
        }
        let engine = engine()?;
        // SAFETY: a new private read-only mapping of an open regular file.
        let base = unsafe {
            libc::mmap(
                ptr::null_mut(),
                size,
                libc::PROT_READ,
                libc::MAP_PRIVATE,
                file.as_raw_fd(),
                0,
            )
        };
        if base == libc::MAP_FAILED {
            return Err(Fault::Unavailable);
        }
        let start = NonNull::new(base.cast::<u8>()).ok_or(Fault::Unavailable)?;
        // SAFETY: the mapping covers `size` readable bytes and, on success,
        // stays mapped for the rest of this single-use process. The caller
        // vouches for its contents.
        match unsafe {
            Component::deserialize_raw(&engine, NonNull::slice_from_raw_parts(start, size))
        } {
            Ok(component) => Ok(Self { component }),
            Err(_) => {
                // SAFETY: nothing kept a pointer into the refused mapping.
                unsafe { libc::munmap(base, size) };
                Err(Fault::InvalidArtifact)
            }
        }
    }

    /// Enforce the guest deadline independently of fuel. This is not a
    /// substitute for the supervisor's process deadline covering compilation,
    /// transport, allocator pressure and native code.
    pub fn invoke(&mut self, limits: Limits, event: &Event, snapshot: &Snapshot) -> Outcome {
        limits.check(event, snapshot)?;
        let engine = self.component.engine();
        let deadline = Instant::now() + Duration::from_millis(limits.wall_ms.into());
        let mut store = Store::new(
            engine,
            Quota {
                memory: limits.wasm_memory_bytes as usize,
                exceeded: false,
            },
        );
        store.limiter(|quota| quota);
        store
            .set_fuel(limits.fuel)
            .map_err(|_| Fault::Unavailable)?;
        store.set_epoch_deadline(1);

        thread::scope(|scope| {
            let (done, receiver) = mpsc::channel::<()>();
            thread::Builder::new()
                .spawn_scoped(scope, move || {
                    let left = deadline.saturating_duration_since(Instant::now());
                    if receiver.recv_timeout(left) == Err(RecvTimeoutError::Timeout) {
                        engine.increment_epoch();
                    }
                })
                .map_err(|_| Fault::Unavailable)?;
            let result = self.call(&mut store, limits, event, snapshot);
            drop(done);
            if store.data().exceeded || Instant::now() >= deadline {
                return Err(Fault::Limit);
            }
            result
        })
    }

    fn call(
        &self,
        store: &mut Store<Quota>,
        limits: Limits,
        event: &Event,
        snapshot: &Snapshot,
    ) -> Outcome {
        let interface = self
            .component
            .get_export_index(None, HANDLER)
            .ok_or(Fault::InvalidArtifact)?;
        let handle = self
            .component
            .get_export_index(Some(&interface), "handle")
            .ok_or(Fault::InvalidArtifact)?;
        let instance = Linker::new(self.component.engine())
            .instantiate(&mut *store, &self.component)
            .map_err(classify)?;
        let function = instance
            .get_typed_func::<(&Event, &Snapshot), (Result<DecisionView, Failure>,)>(
                &mut *store,
                &handle,
            )
            .map_err(|_| Fault::InvalidArtifact)?;
        let (response,) = function
            .call(&mut *store, (event, snapshot))
            .map_err(classify)?;
        let decision = match response {
            Ok(view) => Ok(view.copy_checked(store, limits)?),
            Err(failure) => Err(failure),
        };
        function.post_return(store).map_err(classify)?;
        Ok(decision)
    }
}

fn classify(error: anyhow::Error) -> Fault {
    match error.downcast_ref::<Trap>() {
        Some(Trap::OutOfFuel | Trap::Interrupt | Trap::StackOverflow) => Fault::Limit,
        _ => Fault::Trap,
    }
}
