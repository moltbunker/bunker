//! Borrow output until every count is checked. Eagerly lifting a list of
//! commands can amplify many references to the same guest memory into a large
//! host allocation. These types mirror the WIT result with lazy Wasmtime views.
use wasmtime::{
    Store,
    component::{ComponentType, Lift, WasmList, WasmStr},
};

use crate::{
    Fault, Limits,
    handler::{Command, Decision, Effect},
};

#[derive(ComponentType, Lift)]
#[component(record)]
pub(crate) struct DecisionView {
    #[component(name = "next-state")]
    next_state: Option<WasmList<u8>>,
    reply: Option<WasmList<u8>>,
    effects: WasmList<EffectView>,
}

#[derive(ComponentType, Lift)]
#[component(variant)]
pub(crate) enum EffectView {
    #[component(name = "send")]
    Send(CommandView),
    #[component(name = "schedule")]
    Schedule(CommandView),
    #[component(name = "infer")]
    Infer(CommandView),
    #[component(name = "tool")]
    Tool(CommandView),
    #[component(name = "build")]
    Build(CommandView),
    #[component(name = "propose-release")]
    ProposeRelease(CommandView),
    #[component(name = "start-service")]
    StartService(CommandView),
}

#[derive(ComponentType, Lift)]
#[component(record)]
pub(crate) struct CommandView {
    binding: WasmStr,
    payload: WasmList<u8>,
}

impl DecisionView {
    pub fn copy_checked<T: 'static>(
        self,
        store: &mut Store<T>,
        limits: Limits,
    ) -> Result<Decision, Fault> {
        if self.effects.len() > limits.effects_per_event as usize
            || self
                .next_state
                .as_ref()
                .is_some_and(|v| v.len() > limits.state_bytes as usize)
            || self
                .reply
                .as_ref()
                .is_some_and(|v| v.len() > limits.reply_bytes as usize)
        {
            return Err(Fault::Limit);
        }

        let mut effects = Vec::with_capacity(self.effects.len());
        let mut remaining = 1 << 20;
        for i in 0..self.effects.len() {
            let effect = self
                .effects
                .get(&mut *store, i)
                .ok_or(Fault::Trap)?
                .map_err(|_| Fault::Trap)?;
            let (kind, view): (fn(Command) -> Effect, _) = match effect {
                EffectView::Send(c) => (Effect::Send, c),
                EffectView::Schedule(c) => (Effect::Schedule, c),
                EffectView::Infer(c) => (Effect::Infer, c),
                EffectView::Tool(c) => (Effect::Tool, c),
                EffectView::Build(c) => (Effect::Build, c),
                EffectView::ProposeRelease(c) => (Effect::ProposeRelease, c),
                EffectView::StartService(c) => (Effect::StartService, c),
            };
            // Preflight permits UTF-8 only, so to_str borrows guest memory.
            let binding = view.binding.to_str(&*store).map_err(|_| Fault::Trap)?;
            if binding.len() > 128 || view.payload.len() > remaining {
                return Err(Fault::Limit);
            }
            remaining -= view.payload.len();
            effects.push(kind(Command {
                binding: binding.into_owned(),
                payload: view.payload.as_le_slice(&*store).to_vec(),
            }));
        }
        Ok(Decision {
            next_state: self.next_state.map(|v| v.as_le_slice(&*store).to_vec()),
            reply: self.reply.map(|v| v.as_le_slice(&*store).to_vec()),
            effects,
        })
    }
}
