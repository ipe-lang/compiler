//! Which runtime values supply `Send` / `Sync`, per compilation target.
//!
//! The effect carriers (`Task` / `Cmd` / `Sub`) are the only values that lack
//! an auto trait: none is `Sync`, and on wasm32 none is `Send` (the runtime's
//! futures and subscriptions are single-threaded there). Lowering records an
//! [`EffectDemand`] wherever an emitted bound meets a concrete value that
//! holds a carrier; admission refuses the first demand the configured target
//! cannot meet ([`first_unmet`]), so a program `ipe` accepts never fails
//! `cargo build` on a missing auto trait of a carrier.

use std::cell::Cell;

use ipe_diagnostics::Span;
use ipe_kernels::Target;

use crate::held::{EnumPayloadTable, Reach, ir_type_reaches};
use crate::ir::{IrType, ModPath};

/// A runtime effect carrier.
#[derive(Clone, Copy, PartialEq, Eq, Debug, serde::Serialize, serde::Deserialize)]
pub enum EffectCarrier {
    /// `IpeTask`, a boxed future.
    Task,
    /// `IpeCmd`.
    Cmd,
    /// `IpeSub`.
    Sub,
}

/// An auto trait a runtime bound or an emitted closure demands.
#[derive(Clone, Copy, PartialEq, Eq, Debug, serde::Serialize, serde::Deserialize)]
pub enum AutoTrait {
    /// `Send`.
    Send,
    /// `Sync`.
    Sync,
}

impl AutoTrait {
    /// The trait's Rust name.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Send => "Send",
            Self::Sync => "Sync",
        }
    }
}

impl EffectCarrier {
    /// The Ipê type name of the carrier.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Task => "Task",
            Self::Cmd => "Cmd",
            Self::Sub => "Sub",
        }
    }

    /// Whether the carrier implements `need` when built for `target`.
    #[must_use]
    pub const fn supplies(self, need: AutoTrait, target: Target) -> bool {
        match self {
            Self::Task | Self::Cmd | Self::Sub => match need {
                AutoTrait::Send => match target {
                    Target::Native => true,
                    Target::WasmClient | Target::WasmWasi => false,
                },
                AutoTrait::Sync => false,
            },
        }
    }
}

/// The first effect carrier a value of type `ty` holds, if any.
///
/// The walk is [`ir_type_reaches`] under [`Reach::Held`]: a function or decoder
/// is an opaque value whose own carrier is judged where it is built. Past the
/// walk's depth ceiling it answers [`EffectCarrier::Task`] (fail closed).
#[must_use]
pub fn held_effect(ty: &IrType, payloads: &EnumPayloadTable) -> Option<EffectCarrier> {
    let found = Cell::new(None);
    let reached = ir_type_reaches(ty, payloads, Reach::Held, &|t| {
        let carrier = match t {
            IrType::Task(_) => EffectCarrier::Task,
            IrType::Cmd(_) => EffectCarrier::Cmd,
            IrType::Sub(_) => EffectCarrier::Sub,
            _ => return false,
        };
        found.set(Some(carrier));
        true
    });
    reached.then(|| found.get().unwrap_or(EffectCarrier::Task))
}

/// One emitted auto-trait obligation on a value holding an effect carrier.
#[derive(Clone, PartialEq, Eq, Debug, serde::Serialize, serde::Deserialize)]
pub struct EffectDemand {
    /// The module of the definition that holds the reference.
    pub home: ModPath,
    /// Start byte of the reference.
    pub lo: u32,
    /// End byte of the reference.
    pub hi: u32,
    /// What demands the trait: a function name, or a closure.
    pub demander: Box<str>,
    /// The carrier the value holds.
    pub carrier: EffectCarrier,
    /// The demanded trait.
    pub need: AutoTrait,
}

impl EffectDemand {
    /// The reference's source span.
    #[must_use]
    pub const fn span(&self) -> Span {
        Span::new(self.lo, self.hi)
    }
}

/// The first demand in `demands` a build for `target` cannot meet.
#[must_use]
pub fn first_unmet(demands: &[EffectDemand], target: Target) -> Option<&EffectDemand> {
    demands.iter().find(|d| !d.carrier.supplies(d.need, target))
}
