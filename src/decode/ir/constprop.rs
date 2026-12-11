use std::collections::HashMap;

use serde::{Deserialize, Serialize};

use crate::decode::disasm::Operand;

use super::{IrInsn, IrOp};

/// One register-indirect site resolved by straight-line constant
/// propagation: the `call`/`jmp` at `addr` reads `reg`, which held
/// `value` when the scan reached it.
///
/// JSON pairs `addr` with `addr_hex` (see [`crate::protocol::addr_hex`]).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct ConstTarget {
    /// Address of the indirect `call`/`jmp`.
    pub addr: u64,
    /// Lowercase register read at `addr`.
    pub reg: String,
    /// Propagated constant value.
    pub value: i64,
}

impl Serialize for ConstTarget {
    fn serialize<S: serde::Serializer>(
        &self,
        serializer: S,
    ) -> std::result::Result<S::Ok, S::Error> {
        use serde::ser::SerializeStruct;
        let mut st = serializer.serialize_struct("ConstTarget", 4)?;
        st.serialize_field("addr", &self.addr)?;
        st.serialize_field("addr_hex", &crate::protocol::addr_hex(self.addr))?;
        st.serialize_field("reg", &self.reg)?;
        st.serialize_field("value", &self.value)?;
        st.end()
    }
}

/// Resolve register-indirect `call`/`jmp` sites by straight-line constant
/// propagation over `rows` (in address order).
///
/// Tracks `mov reg, imm` (single `Copy` with `[Reg, Imm]` operands) and
/// `mov reg, reg` chains; any other write to a register (any row naming
/// it in `outputs`) kills the constant. An indirect `Call`/`Branch`
/// with no `target` and a single `Reg` operand resolves when that
/// register is currently constant.
///
/// Conservative by design: exact register-name matches only (no
/// subregister aliasing: `mov eax, 1` does not resolve a later `call
/// rax`), single straight-line pass (no branches, no memory, no
/// arithmetic folding, `xor eax, eax` kills rather than resolving to
/// zero). Callers must scope `rows` to one block; values never cross
/// control flow.
#[must_use]
pub fn resolve_const_indirect(rows: &[IrInsn]) -> Vec<ConstTarget> {
    let mut consts: HashMap<String, i64> = HashMap::new();
    let mut out = Vec::new();
    for row in rows {
        if row.op == IrOp::Copy {
            if let [Operand::Reg { reg: dst, .. }, Operand::Imm { value, .. }] =
                row.operands.as_slice()
            {
                consts.insert(dst.clone(), *value);
                continue;
            }
            if let [Operand::Reg { reg: dst, .. }, Operand::Reg { reg: src, .. }] =
                row.operands.as_slice()
            {
                if let Some(v) = consts.get(src).copied() {
                    consts.insert(dst.clone(), v);
                } else {
                    consts.remove(dst);
                }
                continue;
            }
        }
        for written in &row.outputs {
            consts.remove(&written.to_lowercase());
        }
        if matches!(row.op, IrOp::Call | IrOp::Branch)
            && row.target.is_none()
            && let [Operand::Reg { reg, .. }] = row.operands.as_slice()
            && let Some(v) = consts.get(reg).copied()
        {
            out.push(ConstTarget {
                addr: row.addr,
                reg: reg.clone(),
                value: v,
            });
        }
    }
    out
}
