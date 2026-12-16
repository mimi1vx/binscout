//! Native decompiler pipeline lift → frame → ABI → SSA → simplify → types →
//! structure → emit, for x86_32, x86_64, and aarch64.

pub mod abi;
pub mod frame;
pub mod func;
pub mod ir;
pub mod lift;
pub mod simplify;
pub mod ssa;

/// Outcome status of decompiling one function.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum DecompileStatus {
    /// Decompilation finished without loss.
    Complete,
    /// Decompilation finished with some loss or fallback.
    Partial,
    /// Decompilation is not supported for this function.
    Unsupported,
}

impl DecompileStatus {
    /// Worse of two statuses: Complete < Partial < Unsupported.
    pub fn worst(self, other: Self) -> Self {
        fn rank(s: DecompileStatus) -> u8 {
            match s {
                DecompileStatus::Complete => 0,
                DecompileStatus::Partial => 1,
                DecompileStatus::Unsupported => 2,
            }
        }
        if rank(other) > rank(self) {
            other
        } else {
            self
        }
    }
}

/// Pipeline stage spending against a [`Budget`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Stage {
    /// Lift machine code to the intermediate representation.
    Lift,
    /// Recover the stack frame.
    Frame,
    /// Apply the calling convention.
    Abi,
    /// Build SSA form.
    Ssa,
    /// Simplify SSA.
    Simplify,
    /// Infer types.
    Types,
    /// Recover structured control flow.
    Structure,
    /// Emit decompiled output.
    Emit,
}

impl Stage {
    fn as_str(self) -> &'static str {
        match self {
            Stage::Lift => "lift",
            Stage::Frame => "frame",
            Stage::Abi => "abi",
            Stage::Ssa => "ssa",
            Stage::Simplify => "simplify",
            Stage::Types => "types",
            Stage::Structure => "structure",
            Stage::Emit => "emit",
        }
    }
}

/// Resource counted against a [`Limits`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Resource {
    /// Instructions lifted or visited.
    Insns,
    /// Basic blocks processed.
    Blocks,
    /// SSA values created or visited.
    Values,
    /// Structuring iterations.
    StructIters,
}

impl Resource {
    fn as_str(self) -> &'static str {
        match self {
            Resource::Insns => "insns",
            Resource::Blocks => "blocks",
            Resource::Values => "values",
            Resource::StructIters => "struct_iters",
        }
    }
}

/// Per-function work limits for one decompilation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limits {
    /// Maximum instructions.
    pub max_insns: usize,
    /// Maximum basic blocks.
    pub max_blocks: usize,
    /// Maximum SSA values.
    pub max_values: usize,
    /// Maximum structuring iterations.
    pub max_struct_iters: usize,
}

/// Default per-function work limits.
pub const DEFAULT_LIMITS: Limits = Limits {
    max_insns: 20_000,
    max_blocks: 4_096,
    max_values: 200_000,
    max_struct_iters: 10_000,
};

impl Default for Limits {
    fn default() -> Self {
        DEFAULT_LIMITS
    }
}

/// A [`Budget`] spend that exceeded its [`Limits`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BudgetExceeded {
    /// Stage that exceeded its limit.
    pub stage: Stage,
    /// Resource that exceeded its limit.
    pub resource: Resource,
    /// Limit that was exceeded.
    pub limit: usize,
}

impl std::fmt::Display for BudgetExceeded {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "decompile budget exceeded at stage {}: {} limit {}",
            self.stage.as_str(),
            self.resource.as_str(),
            self.limit
        )
    }
}

impl std::error::Error for BudgetExceeded {}

fn idx(resource: Resource) -> usize {
    match resource {
        Resource::Insns => 0,
        Resource::Blocks => 1,
        Resource::Values => 2,
        Resource::StructIters => 3,
    }
}

/// Per-function accounting against [`Limits`], one counter per [`Resource`].
#[derive(Debug, Clone)]
pub struct Budget {
    limits: Limits,
    used: [usize; 4],
}

impl Budget {
    /// Budget starting from zero usage under `limits`.
    pub fn new(limits: Limits) -> Self {
        Budget {
            limits,
            used: [0; 4],
        }
    }

    /// Add `n` (saturating) to `resource`; Err once the total exceeds its limit.
    pub fn spend(
        &mut self,
        stage: Stage,
        resource: Resource,
        n: usize,
    ) -> Result<(), BudgetExceeded> {
        let i = idx(resource);
        self.used[i] = self.used[i].saturating_add(n);
        let limit = match resource {
            Resource::Insns => self.limits.max_insns,
            Resource::Blocks => self.limits.max_blocks,
            Resource::Values => self.limits.max_values,
            Resource::StructIters => self.limits.max_struct_iters,
        };
        if self.used[i] > limit {
            Err(BudgetExceeded {
                stage,
                resource,
                limit,
            })
        } else {
            Ok(())
        }
    }

    /// Amount spent so far on `resource`.
    pub fn used(&self, resource: Resource) -> usize {
        self.used[idx(resource)]
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn spend_within_limit_ok() {
        let limits = Limits {
            max_insns: 10,
            ..DEFAULT_LIMITS
        };
        let mut budget = Budget::new(limits);
        assert_eq!(budget.spend(Stage::Lift, Resource::Insns, 10), Ok(()));
        assert_eq!(budget.used(Resource::Insns), 10);
    }

    #[test]
    fn spend_over_limit_errs() {
        let limits = Limits {
            max_insns: 10,
            ..DEFAULT_LIMITS
        };
        let mut budget = Budget::new(limits);
        assert_eq!(budget.spend(Stage::Lift, Resource::Insns, 10), Ok(()));
        assert_eq!(
            budget.spend(Stage::Lift, Resource::Insns, 1),
            Err(BudgetExceeded {
                stage: Stage::Lift,
                resource: Resource::Insns,
                limit: 10,
            })
        );
    }

    #[test]
    fn resources_are_independent() {
        let limits = Limits {
            max_insns: 10,
            ..DEFAULT_LIMITS
        };
        let mut budget = Budget::new(limits);
        assert_eq!(budget.spend(Stage::Lift, Resource::Insns, 10), Ok(()));
        assert!(budget.spend(Stage::Lift, Resource::Insns, 1).is_err());
        assert_eq!(budget.spend(Stage::Ssa, Resource::Values, 5), Ok(()));
    }

    #[test]
    fn worst_orders() {
        assert_eq!(
            DecompileStatus::Complete.worst(DecompileStatus::Partial),
            DecompileStatus::Partial
        );
        assert_eq!(
            DecompileStatus::Unsupported.worst(DecompileStatus::Complete),
            DecompileStatus::Unsupported
        );
        assert_eq!(
            DecompileStatus::Partial.worst(DecompileStatus::Partial),
            DecompileStatus::Partial
        );
    }

    #[test]
    fn status_serializes_lowercase() {
        assert_eq!(
            serde_json::to_string(&DecompileStatus::Partial).unwrap(),
            "\"partial\""
        );
    }

    #[test]
    fn display_text() {
        let exceeded = BudgetExceeded {
            stage: Stage::Lift,
            resource: Resource::Insns,
            limit: 10,
        };
        assert_eq!(
            exceeded.to_string(),
            "decompile budget exceeded at stage lift: insns limit 10"
        );
    }
}
