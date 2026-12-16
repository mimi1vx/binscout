//! Whole-function lifting of an analysis function to the semantic IR.

use std::collections::BTreeMap;

use crate::arch::Arch;
use crate::engine::analysis::Function;
use crate::engine::decompile::ir::{LiftedInsn, Stmt};
use crate::engine::decompile::lift::lift_insn;
use crate::engine::decompile::{Budget, BudgetExceeded, Resource, Stage};

/// One lifted basic block.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LiftedBlock {
    /// Address of the block's first instruction.
    pub start: u64,
    /// Lifted instructions in address order.
    pub insns: Vec<LiftedInsn>,
    /// Direct CFG successor block starts, sorted.
    pub succs: Vec<u64>,
}

/// A whole function lifted to the semantic IR.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LiftedFunc {
    /// Architecture the function was lifted as.
    pub arch: Arch,
    /// Function entry address.
    pub entry: u64,
    /// Lifted blocks keyed by start address.
    pub blocks: BTreeMap<u64, LiftedBlock>,
    /// `(address, mnemonic)` of every [`Stmt::Unlifted`], ascending.
    pub unlifted: Vec<(u64, String)>,
    /// Human-readable non-fatal notes; later stages append.
    pub warnings: Vec<String>,
}

/// Lift every block of `func`.
///
/// Returns `Ok(None)` when the function's architecture is unsupported,
/// detected by the first instruction failing to lift.
///
/// # Errors
/// [`BudgetExceeded`] when the block or instruction budget is exceeded.
pub fn lift_function(
    arch: Arch,
    func: &Function,
    budget: &mut Budget,
) -> Result<Option<LiftedFunc>, BudgetExceeded> {
    let arch = func.decode_arch.unwrap_or(arch);
    budget.spend(Stage::Lift, Resource::Blocks, func.blocks.len())?;
    let mut blocks: BTreeMap<u64, LiftedBlock> = BTreeMap::new();
    let mut unlifted: Vec<(u64, String)> = Vec::new();
    let mut first = true;
    for (start, block) in &func.blocks {
        let mut insns = Vec::new();
        for insn in &block.insns {
            budget.spend(Stage::Lift, Resource::Insns, 1)?;
            let lifted = match lift_insn(arch, insn) {
                Some(lifted) => lifted,
                None if first => return Ok(None),
                None => LiftedInsn {
                    addr: insn.addr,
                    size: insn.size,
                    stmts: vec![Stmt::Unlifted {
                        mnem: insn.mnem.clone(),
                    }],
                },
            };
            first = false;
            for stmt in &lifted.stmts {
                if let Stmt::Unlifted { mnem } = stmt {
                    unlifted.push((lifted.addr, mnem.clone()));
                }
            }
            insns.push(lifted);
        }
        blocks.insert(
            *start,
            LiftedBlock {
                start: *start,
                insns,
                succs: func.successors(*start),
            },
        );
    }
    unlifted.sort_by_key(|(addr, _)| *addr);
    Ok(Some(LiftedFunc {
        arch,
        entry: func.entry,
        blocks,
        unlifted,
        warnings: Vec::new(),
    }))
}
