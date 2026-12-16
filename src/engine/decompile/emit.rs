//! Flat C emitter: render a simplified SSA function (or, for the budget
//! fallback, a lifted function) as labels-and-gotos C lines.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

use crate::engine::decompile::DecompileStatus;
use crate::engine::decompile::abi::CallConv;
use crate::engine::decompile::func::LiftedFunc;
use crate::engine::decompile::ir::{
    BinOp, CallTarget, Cond, Expr, FlagKind, LiftedInsn, Stmt, UnOp, Var,
};
use crate::engine::decompile::ssa::SsaFunc;
use crate::engine::decompile::structure::Node;
use crate::engine::decompile::types::{CType, TypeMap, Webs};

/// One line of decompiled C.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct DecompLine {
    /// Address of the source instruction, if this line came from one.
    pub addr: Option<u64>,
    /// Indentation level (4 spaces per level in [`Decompiled::text`]).
    pub indent: u16,
    /// Line text with any function-name tokens still unresolved.
    pub text: String,
}

impl Serialize for DecompLine {
    fn serialize<S: serde::Serializer>(
        &self,
        serializer: S,
    ) -> std::result::Result<S::Ok, S::Error> {
        use serde::ser::SerializeStruct;
        let mut st = serializer.serialize_struct("DecompLine", 4)?;
        st.serialize_field("addr", &self.addr)?;
        st.serialize_field("addr_hex", &self.addr.map(crate::protocol::addr_hex))?;
        st.serialize_field("indent", &self.indent)?;
        st.serialize_field("text", &self.text)?;
        st.end()
    }
}

/// Decompilation result for one function.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Decompiled {
    /// Function entry address.
    pub entry: u64,
    /// Canonical architecture name.
    pub arch: String,
    /// Calling convention assumed, or `None` when unsupported.
    pub conv: Option<CallConv>,
    /// How completely the function decompiled.
    pub status: DecompileStatus,
    /// Signature line text (line 0 of `lines`).
    pub signature: String,
    /// Emitted lines in order.
    pub lines: Vec<DecompLine>,
    /// Non-fatal notes.
    pub warnings: Vec<String>,
}

impl Decompiled {
    /// Text with name tokens resolved; 4 spaces per indent level, lines joined by '\n'.
    pub fn text(&self) -> String {
        self.lines
            .iter()
            .map(|line| format!("{}{}", "    ".repeat(line.indent as usize), line.text))
            .collect::<Vec<_>>()
            .join("\n")
    }

    /// Replace every name token with names(addr) or the default `sub_<hex>` / `L_<hex>`.
    pub fn resolve_names(&mut self, names: &dyn Fn(u64) -> Option<String>) {
        for line in &mut self.lines {
            line.text = resolve_tokens(&line.text, names);
        }
        self.signature = resolve_tokens(&self.signature, names);
    }
}

/// Unresolved function-name token for `addr`.
fn name_token(addr: u64) -> String {
    format!("\u{1}F{addr:x}\u{1}")
}

/// Replace every `\u{1}F<hex>\u{1}` token in `text`.
fn resolve_tokens(text: &str, names: &dyn Fn(u64) -> Option<String>) -> String {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(start) = rest.find('\u{1}') {
        out.push_str(&rest[..start]);
        let after = &rest[start + 1..];
        match after.find('\u{1}') {
            Some(end) if after[..end].starts_with('F') => {
                let hex = &after[1..end];
                match u64::from_str_radix(hex, 16) {
                    Ok(addr) => {
                        out.push_str(&names(addr).unwrap_or_else(|| format!("sub_{addr:x}")));
                    }
                    Err(_) => {
                        out.push('\u{1}');
                        out.push_str(&after[..=end]);
                    }
                }
                rest = &after[end + 1..];
            }
            _ => {
                out.push('\u{1}');
                rest = after;
            }
        }
    }
    out.push_str(rest);
    out
}

/// Base variable of `var`, unwrapping SSA versions.
fn base_var(var: &Var) -> Var {
    match var {
        Var::Ssa { base, .. } => base_var(base),
        other => other.clone(),
    }
}

/// SSA version of `var`, or 0 for a plain variable.
fn version_of(var: &Var) -> u32 {
    match var {
        Var::Ssa { version, .. } => *version,
        _ => 0,
    }
}

/// True for a version of the stack-pointer register.
fn is_sp(var: &Var) -> bool {
    matches!(base_var(var), Var::Reg { ref name, .. } if matches!(name.as_str(), "rsp" | "esp" | "sp"))
}

/// `uint<bits>_t` for a width, falling back to 64 for a widthless variable.
fn uint_type(bits: u16) -> String {
    let bits = if bits == 0 { 64 } else { bits };
    format!("uint{bits}_t")
}

/// Declarator text for `name` of type `ty`, e.g. `uint32_t *a1`.
fn decl_text(ty: &CType, name: &str) -> String {
    match ty {
        CType::Ptr(_) | CType::Code => format!("{}{name}", ty.render()),
        _ => format!("{} {name}", ty.render()),
    }
}

/// True when `expr` is a comparison, optionally zero-extended.
fn is_bool_core(expr: &Expr) -> bool {
    match expr {
        Expr::Cmp { .. } | Expr::CondOf { .. } => true,
        Expr::Ext {
            signed: false, a, ..
        } => is_bool_core(a),
        _ => false,
    }
}

/// Drop extension/truncation wrappers whose width the target type already
/// carries, as recorded by type inference.
fn unwrap_for_target<'e>(expr: &'e Expr, target: &CType) -> &'e Expr {
    let mut current = expr;
    loop {
        match current {
            Expr::Ext { a, .. } if matches!(target, CType::Bool) && is_bool_core(a) => {
                current = a;
            }
            Expr::Ext { a, .. } if matches!(target, CType::Int { bits, .. } if a.bits() == *bits) =>
            {
                current = a;
            }
            Expr::Trunc { bits, a } if matches!(target, CType::Int { bits: target_bits, .. } if bits == target_bits) =>
            {
                current = a;
            }
            _ => break,
        }
    }
    current
}

/// Variable naming and declaration state for one emission.
struct Ctx {
    /// Web name per SSA variable (empty in lifted mode).
    names: BTreeMap<Var, String>,
    /// Param name per param variable.
    params: BTreeMap<Var, String>,
    /// Names of params, so a web containing one is never declared.
    param_names: BTreeSet<String>,
    /// Declarations collected so far: name -> type.
    decls: BTreeMap<String, CType>,
    /// Phi webs shared with type inference.
    webs: Webs,
    /// Inferred types (empty in lifted mode).
    types: TypeMap,
}

impl Ctx {
    /// Inferred type of `var`'s web, if known.
    fn var_type(&self, var: &Var) -> Option<CType> {
        self.types.vars.get(&self.webs.of(var)).cloned()
    }

    /// True when `expr` already reads as a signed `width`-bit value, so a
    /// signed cast would be redundant: a signed web variable, a truncation
    /// of one to `width`, or a `width`-bit constant.
    fn signed_ready(&self, expr: &Expr, width: u16) -> bool {
        let ready_var = |var: &Var| {
            matches!(
                self.var_type(var),
                Some(CType::Int {
                    bits,
                    signed: Some(true)
                }) if bits == width
            )
        };
        match expr {
            Expr::Var(var) => ready_var(var),
            Expr::Trunc { bits, a } if *bits == width => {
                matches!(&**a, Expr::Var(var) if ready_var(var))
            }
            Expr::Const { bits, .. } => *bits == width,
            _ => false,
        }
    }

    /// `(place, pointee bits, indexed)` when `addr` dereferences a
    /// pointer-typed web: the web itself, or the web plus a constant
    /// offset that is a whole number of pointee-sized steps.
    fn ptr_place(&self, addr: &Expr) -> Option<(String, u16, bool)> {
        fn pointee(ctx: &Ctx, var: &Var) -> Option<u16> {
            match ctx.var_type(var) {
                Some(CType::Ptr(inner)) => match *inner {
                    CType::Int { bits, .. } => Some(bits),
                    _ => None,
                },
                _ => None,
            }
        }
        fn indexed(name: String, offset: i64, bits: u16) -> Option<(String, u16, bool)> {
            let elem = i64::from(bits / 8);
            if elem <= 0 || offset % elem != 0 {
                return None;
            }
            let k = offset / elem;
            if k == 0 {
                Some((name, bits, false))
            } else {
                Some((format!("{name}[{k}]"), bits, true))
            }
        }
        match addr {
            Expr::Var(var) => pointee(self, var).map(|bits| (self.var_name(var), bits, false)),
            Expr::Bin { op, a, b, .. } => {
                fn const_of(expr: &Expr) -> Option<i64> {
                    match expr {
                        Expr::Const { value, .. } => i64::try_from(*value).ok(),
                        _ => None,
                    }
                }
                fn var_of(expr: &Expr) -> Option<&Var> {
                    match expr {
                        Expr::Var(var) => Some(var),
                        _ => None,
                    }
                }
                if matches!(op, BinOp::Add)
                    && let (Some(var), Some(off)) = (var_of(a), const_of(b))
                    && let Some(bits) = pointee(self, var)
                {
                    return indexed(self.var_name(var), off, bits);
                }
                if matches!(op, BinOp::Add)
                    && let (Some(var), Some(off)) = (var_of(b), const_of(a))
                    && let Some(bits) = pointee(self, var)
                {
                    return indexed(self.var_name(var), off, bits);
                }
                if matches!(op, BinOp::Sub)
                    && let (Some(var), Some(off)) = (var_of(a), const_of(b))
                    && let Some(bits) = pointee(self, var)
                {
                    return indexed(self.var_name(var), -off, bits);
                }
                None
            }
            _ => None,
        }
    }

    /// Name of `var` as a C identifier.
    fn var_name(&self, var: &Var) -> String {
        if let Some(name) = self.names.get(var) {
            return name.clone();
        }
        if let Some(name) = self.params.get(var) {
            return name.clone();
        }
        let version = match var {
            Var::Ssa { version, .. } => Some(*version),
            _ => None,
        };
        match base_var(var) {
            Var::Reg { name, .. } => match (version, is_sp(var)) {
                (Some(v), false) => format!("{name}_{v}"),
                _ => name,
            },
            Var::Stack { off, .. } => stack_name(off),
            Var::Temp { id, .. } => match version {
                Some(v) => format!("t{id}_{v}"),
                None => format!("t{id}"),
            },
            Var::Flags => match version {
                Some(v) => format!("flags_{v}"),
                None => "flags".to_owned(),
            },
            Var::Ssa { .. } => unreachable!("base_var unwraps nested versions"),
        }
    }

    /// Record a declaration candidate for a defined variable.
    fn declare(&mut self, var: &Var) {
        if self.params.contains_key(var) || is_sp(var) || matches!(base_var(var), Var::Flags) {
            return;
        }
        let name = self.var_name(var);
        if self.param_names.contains(&name) || matches!(name.as_str(), "rsp" | "esp" | "sp") {
            return;
        }
        let ty = self.var_type(var).unwrap_or_else(|| CType::Int {
            bits: var.bits(),
            signed: None,
        });
        if matches!(ty, CType::Int { bits: 0, .. }) {
            return;
        }
        self.decls.entry(name).or_insert(ty);
    }

    /// C text for `expr`; parenthesise a binary/compare/select when nested.
    fn expr(&self, expr: &Expr, nested: bool) -> String {
        let core = self.expr_core(expr);
        if nested
            && matches!(
                expr,
                Expr::Bin { .. } | Expr::Cmp { .. } | Expr::Select { .. }
            )
        {
            format!("({core})")
        } else {
            core
        }
    }

    fn expr_core(&self, expr: &Expr) -> String {
        match expr {
            Expr::Var(var) => self.var_name(var),
            Expr::Const { value, .. } => {
                if *value < 10 {
                    value.to_string()
                } else {
                    format!("{value:#x}")
                }
            }
            Expr::Load { addr, bits } => match self.ptr_place(addr) {
                Some((place, pointee, indexed)) if pointee == *bits => {
                    if indexed {
                        place
                    } else {
                        format!("*{place}")
                    }
                }
                _ => format!("*({} *)({})", uint_type(*bits), self.expr(addr, false)),
            },
            Expr::Un { op, a, .. } => {
                let prefix = match op {
                    UnOp::Neg => "-",
                    UnOp::Not => "~",
                    UnOp::LNot => "!",
                };
                format!("{prefix}{}", self.expr(a, true))
            }
            Expr::Bin { op, a, b, bits } => {
                let left = if matches!(op, BinOp::SDiv | BinOp::SRem | BinOp::AShr)
                    && !self.signed_ready(a, *bits)
                {
                    format!("(int{}_t){}", signed_bits(*bits, a), self.expr(a, true))
                } else {
                    self.expr(a, true)
                };
                format!("{} {} {}", left, bin_op_str(*op), self.expr(b, true))
            }
            Expr::Cmp { cc, a, b } => self.cmp_text(*cc, a, b),
            Expr::FlagsOf { kind, a, b, .. } => {
                format!(
                    "__flags_{}({}, {})",
                    flag_kind_str(*kind),
                    self.expr(a, false),
                    self.expr(b, false)
                )
            }
            Expr::CondOf { cc, flags } => {
                format!("__cond_{}({})", cond_str(*cc), self.expr(flags, false))
            }
            Expr::Ext { signed, bits, a } => {
                if *signed {
                    let src = {
                        let s = a.bits();
                        if s == 0 { *bits } else { s }
                    };
                    format!("(int{bits}_t)(int{src}_t){}", self.expr(a, true))
                } else {
                    format!("({}){}", uint_type(*bits), self.expr(a, true))
                }
            }
            Expr::Trunc { bits, a } => {
                // A variable already typed at the truncation width needs
                // no cast: the narrowing was inferred, not performed here.
                if let Expr::Var(var) = &**a
                    && matches!(
                        self.var_type(var),
                        Some(CType::Int {
                            bits: web_bits,
                            ..
                        }) if web_bits == *bits
                    )
                {
                    return self.var_name(var);
                }
                format!("({}){}", uint_type(*bits), self.expr(a, true))
            }
            Expr::Select { cond, t, f, .. } => {
                format!(
                    "{} ? {} : {}",
                    self.expr(cond, true),
                    self.expr(t, true),
                    self.expr(f, true)
                )
            }
            Expr::Intrinsic { name, args, .. } => {
                let args: Vec<String> = args.iter().map(|arg| self.expr(arg, false)).collect();
                format!("__{name}({})", args.join(", "))
            }
        }
    }

    fn cmp_text(&self, cc: Cond, a: &Expr, b: &Expr) -> String {
        match cc {
            Cond::Ovf | Cond::NoOvf | Cond::Parity | Cond::NoParity => {
                format!(
                    "__cmp_{}({}, {})",
                    cond_str(cc),
                    self.expr(a, false),
                    self.expr(b, false)
                )
            }
            _ => {
                let op = cond_op_str(cc);
                if is_signed_cond(cc) {
                    let width = if a.bits() != 0 { a.bits() } else { b.bits() };
                    if self.signed_ready(a, width) && self.signed_ready(b, width) {
                        format!("{} {op} {}", self.expr(a, true), self.expr(b, true))
                    } else {
                        let bits = signed_bits(a.bits(), a);
                        format!(
                            "(int{bits}_t){} {op} (int{bits}_t){}",
                            self.expr(a, true),
                            self.expr(b, true)
                        )
                    }
                } else {
                    format!("{} {op} {}", self.expr(a, true), self.expr(b, true))
                }
            }
        }
    }
}

/// C identifier for a stack slot.
fn stack_name(off: i64) -> String {
    if off < 0 {
        format!("local_{:x}", off.unsigned_abs())
    } else {
        format!("stack_{off:x}")
    }
}

/// Width for a signed cast: `fallback` when the other side is widthless.
fn signed_bits(bits: u16, other: &Expr) -> u16 {
    if bits != 0 {
        bits
    } else if other.bits() != 0 {
        other.bits()
    } else {
        64
    }
}

fn bin_op_str(op: BinOp) -> &'static str {
    match op {
        BinOp::Add => "+",
        BinOp::Sub => "-",
        BinOp::Mul => "*",
        BinOp::UDiv | BinOp::SDiv => "/",
        BinOp::URem | BinOp::SRem => "%",
        BinOp::And => "&",
        BinOp::Or => "|",
        BinOp::Xor => "^",
        BinOp::Shl | BinOp::LShr | BinOp::AShr => {
            if matches!(op, BinOp::Shl) {
                "<<"
            } else {
                ">>"
            }
        }
        BinOp::LAnd => "&&",
        BinOp::LOr => "||",
    }
}

fn is_signed_cond(cc: Cond) -> bool {
    matches!(
        cc,
        Cond::Slt | Cond::Sle | Cond::Sgt | Cond::Sge | Cond::Neg | Cond::Pos
    )
}

fn cond_op_str(cc: Cond) -> &'static str {
    match cc {
        Cond::Eq => "==",
        Cond::Ne => "!=",
        Cond::Ult | Cond::Slt | Cond::Neg => "<",
        Cond::Ule | Cond::Sle => "<=",
        Cond::Ugt | Cond::Sgt => ">",
        Cond::Uge | Cond::Sge | Cond::Pos => ">=",
        Cond::Ovf | Cond::NoOvf | Cond::Parity | Cond::NoParity => "!=",
    }
}

fn cond_str(cc: Cond) -> &'static str {
    match cc {
        Cond::Eq => "eq",
        Cond::Ne => "ne",
        Cond::Ult => "ult",
        Cond::Ule => "ule",
        Cond::Ugt => "ugt",
        Cond::Uge => "uge",
        Cond::Slt => "slt",
        Cond::Sle => "sle",
        Cond::Sgt => "sgt",
        Cond::Sge => "sge",
        Cond::Neg => "neg",
        Cond::Pos => "pos",
        Cond::Ovf => "ovf",
        Cond::NoOvf => "novf",
        Cond::Parity => "parity",
        Cond::NoParity => "noparity",
    }
}

fn flag_kind_str(kind: FlagKind) -> &'static str {
    match kind {
        FlagKind::Sub => "sub",
        FlagKind::Add => "add",
        FlagKind::And => "and",
        FlagKind::Logic => "logic",
    }
}

/// One block's instructions in emission order.
struct BlockView<'a> {
    start: u64,
    insns: &'a [LiftedInsn],
}

fn line(addr: Option<u64>, indent: u16, text: String) -> DecompLine {
    DecompLine { addr, indent, text }
}

/// Render one statement into `body`, recording goto targets in `labels`.
fn stmt_lines(
    stmt: &Stmt,
    addr: u64,
    next: Option<u64>,
    indent: u16,
    ctx: &mut Ctx,
    labels: &mut BTreeSet<u64>,
    body: &mut Vec<DecompLine>,
) {
    let push = |text: String, body: &mut Vec<DecompLine>| {
        body.push(line(Some(addr), indent, text));
    };
    match stmt {
        Stmt::Assign { dst, src } => {
            if is_sp(dst) {
                return;
            }
            ctx.declare(dst);
            let target = ctx.var_type(dst).unwrap_or(CType::Int {
                bits: dst.bits(),
                signed: None,
            });
            let src = unwrap_for_target(src, &target);
            let text = format!("{} = {};", ctx.var_name(dst), ctx.expr(src, false));
            push(text, body);
        }
        Stmt::Store {
            addr: a,
            value,
            bits,
        } => {
            let (lhs, rendered) = match ctx.ptr_place(a) {
                Some((place, pointee, indexed)) if pointee == *bits => {
                    let target = CType::Int {
                        bits: *bits,
                        signed: None,
                    };
                    let lhs = if indexed { place } else { format!("*{place}") };
                    (lhs, ctx.expr(unwrap_for_target(value, &target), false))
                }
                _ => (
                    format!("*({} *)({})", uint_type(*bits), ctx.expr(a, false)),
                    ctx.expr(value, false),
                ),
            };
            let text = format!("{lhs} = {rendered};");
            push(text, body);
        }
        Stmt::Call {
            target, args, ret, ..
        } => {
            let callee = match target {
                CallTarget::Direct(target) => name_token(*target),
                CallTarget::Indirect(expr) => {
                    format!("(*(code *)({}))", ctx.expr(expr, false))
                }
            };
            let args: Vec<String> = args.iter().map(|arg| ctx.expr(arg, false)).collect();
            let call = format!("{}({})", callee, args.join(", "));
            let text = match ret {
                Some(ret) if !is_sp(ret) => {
                    ctx.declare(ret);
                    format!("{} = {};", ctx.var_name(ret), call)
                }
                _ => format!("{call};"),
            };
            push(text, body);
        }
        Stmt::Branch { target } => {
            if next != Some(*target) {
                labels.insert(*target);
                push(format!("goto L_{target:x};"), body);
            }
        }
        Stmt::CBranch {
            cond,
            taken,
            fallthrough,
        } => {
            labels.insert(*taken);
            let cond = unwrap_for_target(cond, &CType::Bool);
            push(
                format!("if ({}) goto L_{taken:x};", ctx.expr(cond, false)),
                body,
            );
            if next != Some(*fallthrough) {
                labels.insert(*fallthrough);
                push(format!("goto L_{fallthrough:x};"), body);
            }
        }
        Stmt::IndirectJump { addr: a } => {
            push(format!("goto *({});", ctx.expr(a, false)), body);
        }
        Stmt::Return { value } => match value {
            Some(value) => {
                let target = ctx.types.ret.clone();
                let value = unwrap_for_target(value, &target);
                push(format!("return {};", ctx.expr(value, false)), body)
            }
            None => push("return;".to_owned(), body),
        },
        Stmt::Phi { .. } => {}
        Stmt::Unlifted { mnem } => {
            let escaped = mnem.replace('\\', "\\\\").replace('"', "\\\"");
            push(format!("__asm__(\"{escaped}\");"), body);
        }
    }
}

/// Name and width of one phi web.
fn web_name(members: &[Var], params: &[Var]) -> (String, u16, bool) {
    // Returns (name, bits, skip_declaration).
    let param_index = params
        .iter()
        .enumerate()
        .filter_map(|(i, p)| members.contains(p).then_some(i))
        .min();
    let widest = |pick: &dyn Fn(&Var) -> bool| -> u16 {
        members
            .iter()
            .filter(|v| pick(v))
            .map(|v| v.bits())
            .max()
            .unwrap_or(0)
    };
    if let Some(i) = param_index {
        return (format!("a{}", i + 1), widest(&|_| true), true);
    }
    if members.iter().any(is_sp) {
        let name = members
            .iter()
            .find(|v| is_sp(v))
            .map(|v| match base_var(v) {
                Var::Reg { name, .. } => name,
                _ => "sp".to_owned(),
            })
            .unwrap_or_else(|| "sp".to_owned());
        return (name, widest(&|_| true), true);
    }
    let stack_offs: Vec<i64> = members
        .iter()
        .filter_map(|v| match base_var(v) {
            Var::Stack { off, .. } if off < 0 => Some(off),
            _ => None,
        })
        .collect();
    if let Some(&off) = stack_offs.iter().min() {
        let bits = widest(&|v| matches!(base_var(v), Var::Stack { off: o, .. } if o == off));
        return (stack_name(off), bits, false);
    }
    let mut regs: Vec<&Var> = members
        .iter()
        .filter(|v| matches!(base_var(v), Var::Reg { .. }))
        .collect();
    if !regs.is_empty() {
        regs.sort_by_key(|v| (version_of(v), (*v).clone()));
        let first = regs[0];
        let (name, _) = match base_var(first) {
            Var::Reg { name, bits } => (name, bits),
            _ => unreachable!("filtered to registers"),
        };
        let bits = widest(&|v| matches!(base_var(v), Var::Reg { name: ref n, .. } if *n == name));
        return (format!("{name}_{}", version_of(first)), bits, false);
    }
    let mut temps: Vec<&Var> = members
        .iter()
        .filter(|v| matches!(base_var(v), Var::Temp { .. }))
        .collect();
    if !temps.is_empty() {
        temps.sort_by_key(|v| (version_of(v), (*v).clone()));
        let first = temps[0];
        let id = match base_var(first) {
            Var::Temp { id, .. } => id,
            _ => unreachable!("filtered to temps"),
        };
        return (
            format!("t{id}_{}", version_of(first)),
            widest(&|_| true),
            false,
        );
    }
    let mut stacks: Vec<&Var> = members
        .iter()
        .filter(|v| matches!(base_var(v), Var::Stack { .. }))
        .collect();
    if !stacks.is_empty() {
        stacks.sort_by_key(|v| (base_var(v), (*v).clone()));
        let off = match base_var(stacks[0]) {
            Var::Stack { off, .. } => off,
            _ => unreachable!("filtered to stack slots"),
        };
        let bits = widest(&|v| matches!(base_var(v), Var::Stack { off: o, .. } if o == off));
        return (stack_name(off), bits, false);
    }
    // Flags webs carry no C variable of their own.
    let lowest = members.iter().map(version_of).min().unwrap_or(0);
    let is_ssa = members.iter().any(|v| matches!(v, Var::Ssa { .. }));
    let name = if is_ssa {
        format!("flags_{lowest}")
    } else {
        "flags".to_owned()
    };
    (name, 0, true)
}

/// Build web names and phi-web declarations for an SSA function.
fn build_ctx(func: &SsaFunc, webs: &Webs, types: &TypeMap) -> Ctx {
    let mut names: BTreeMap<Var, String> = BTreeMap::new();
    let mut decls: BTreeMap<String, CType> = BTreeMap::new();
    for (root, members) in webs.groups() {
        let mut members = members.clone();
        members.sort();
        members.dedup();
        let (name, bits, skip) = web_name(&members, &func.params);
        for member in &members {
            names.insert(member.clone(), name.clone());
        }
        // Only phi webs seed declarations; singletons are declared when
        // their defining statement renders, so never-defined values
        // (call clobbers) stay undeclared.
        if !skip && webs.phi_roots().contains(root) {
            let ty = types.vars.get(root).cloned().unwrap_or(CType::Int {
                bits: if bits == 0 { 64 } else { bits },
                signed: None,
            });
            if bits != 0 || types.vars.contains_key(root) {
                decls.entry(name).or_insert(ty);
            }
        }
    }

    let mut params: BTreeMap<Var, String> = BTreeMap::new();
    let mut param_names: BTreeSet<String> = BTreeSet::new();
    for (i, param) in func.params.iter().enumerate() {
        let name = format!("a{}", i + 1);
        params.insert(param.clone(), name.clone());
        param_names.insert(name);
    }

    Ctx {
        names,
        params,
        param_names,
        decls,
        webs: webs.clone(),
        types: types.clone(),
    }
}

/// Signature line text for an SSA function.
fn ssa_signature(func: &SsaFunc, types: &TypeMap) -> String {
    // `types.params` carries the prototype parameter list when one is
    // known, which may be longer or shorter than the inferred parameters.
    let params = if types.params.is_empty() {
        "void".to_owned()
    } else {
        (0..types.params.len())
            .map(|i| {
                let ty = types.params.get(i).cloned().unwrap_or_else(|| {
                    let bits = func.params.get(i).map_or(0, Var::bits);
                    CType::Int {
                        bits: if bits == 0 {
                            func.conv.reg_bits()
                        } else {
                            bits
                        },
                        signed: None,
                    }
                });
                decl_text(&ty, &format!("a{}", i + 1))
            })
            .collect::<Vec<_>>()
            .join(", ")
    };
    format!(
        "{} {}({params})",
        types.ret.render(),
        name_token(func.entry)
    )
}

/// Render a simplified SSA function as flat C lines.
pub fn emit_ssa(func: &SsaFunc, webs: &Webs, types: &TypeMap) -> Vec<DecompLine> {
    let mut ctx = build_ctx(func, webs, types);
    let blocks: Vec<BlockView<'_>> = func
        .blocks
        .values()
        .map(|block| BlockView {
            start: block.start,
            insns: &block.insns,
        })
        .collect();

    let signature = ssa_signature(func, types);

    // Declarations also cover defined singletons (call returns, plain
    // assigns); ctx.decls seeds from phi webs and grows while rendering.
    render_body(func.entry, signature, &blocks, &mut ctx, false)
}

/// Flat layout: render bodies first so declarations gathered while
/// rendering can precede them.
fn render_body(
    entry: u64,
    signature: String,
    blocks: &[BlockView<'_>],
    ctx: &mut Ctx,
    suppress_decls: bool,
) -> Vec<DecompLine> {
    // Render bodies first so ctx.decls collects every defined singleton.
    let mut labels: BTreeSet<u64> = BTreeSet::new();
    let mut bodies: Vec<Vec<DecompLine>> = Vec::with_capacity(blocks.len());
    for (index, block) in blocks.iter().enumerate() {
        let next = blocks.get(index + 1).map(|b| b.start);
        let mut body = Vec::new();
        for insn in block.insns {
            for stmt in &insn.stmts {
                stmt_lines(stmt, insn.addr, next, 1, ctx, &mut labels, &mut body);
            }
        }
        bodies.push(body);
    }

    let mut lines = vec![
        line(Some(entry), 0, signature),
        line(None, 0, "{".to_owned()),
    ];
    if !suppress_decls {
        for (name, ty) in &ctx.decls {
            lines.push(line(None, 1, format!("{};", decl_text(ty, name))));
        }
    }
    for (block, body) in blocks.iter().zip(bodies) {
        if labels.contains(&block.start) {
            lines.push(line(Some(block.start), 0, format!("L_{:x}:", block.start)));
        }
        lines.extend(body);
    }
    lines.push(line(None, 0, "}".to_owned()));
    lines
}

/// Render a lifted (pre-SSA) function as flat C lines, for the budget fallback.
pub fn emit_lifted(func: &LiftedFunc) -> Vec<DecompLine> {
    let mut ctx = Ctx {
        names: BTreeMap::new(),
        params: BTreeMap::new(),
        param_names: BTreeSet::new(),
        decls: BTreeMap::new(),
        webs: Webs::default(),
        types: TypeMap {
            vars: BTreeMap::new(),
            params: Vec::new(),
            ret: CType::Void,
        },
    };
    let blocks: Vec<BlockView<'_>> = func
        .blocks
        .values()
        .map(|block| BlockView {
            start: block.start,
            insns: &block.insns,
        })
        .collect();
    let signature = format!("void {}(void)", name_token(func.entry));
    render_body(func.entry, signature, &blocks, &mut ctx, true)
}

/// True for a statement consumed by structuring rather than printed in a block.
fn is_terminator(stmt: &Stmt) -> bool {
    matches!(
        stmt,
        Stmt::Branch { .. }
            | Stmt::CBranch { .. }
            | Stmt::Return { .. }
            | Stmt::IndirectJump { .. }
    )
}

/// Render the non-terminator statements of block `addr`, or its terminator
/// statement when `term` is set.
fn block_stmt_lines(
    func: &SsaFunc,
    addr: u64,
    term: bool,
    indent: u16,
    ctx: &mut Ctx,
    out: &mut Vec<DecompLine>,
) {
    let Some(block) = func.blocks.get(&addr) else {
        return;
    };
    let mut labels = BTreeSet::new();
    for insn in &block.insns {
        for stmt in &insn.stmts {
            if is_terminator(stmt) != term {
                continue;
            }
            stmt_lines(stmt, insn.addr, None, indent, ctx, &mut labels, out);
        }
    }
}

/// The single If inside a one-child [`Node::Seq`], or a bare If node.
fn single_if(node: &Node) -> Option<&Node> {
    match node {
        Node::If { .. } => Some(node),
        Node::Seq(children) if children.len() == 1 => match &children[0] {
            n @ Node::If { .. } => Some(n),
            _ => None,
        },
        _ => None,
    }
}

/// Render an If node; `prefix` is `if` or `} else if`.
fn render_if(
    node: &Node,
    prefix: &str,
    indent: u16,
    func: &SsaFunc,
    ctx: &mut Ctx,
    out: &mut Vec<DecompLine>,
) {
    let Node::If {
        cond,
        then,
        els,
        addr,
    } = node
    else {
        return;
    };
    out.push(line(
        Some(*addr),
        indent,
        format!("{prefix} ({}) {{", ctx.expr(cond, false)),
    ));
    render_node(then, indent + 1, func, ctx, out);
    match els {
        None => out.push(line(Some(*addr), indent, "}".to_owned())),
        Some(els) => {
            if let Some(inner) = single_if(els) {
                render_if(inner, "} else if", indent, func, ctx, out);
            } else {
                out.push(line(Some(*addr), indent, "} else {".to_owned()));
                render_node(els, indent + 1, func, ctx, out);
                out.push(line(Some(*addr), indent, "}".to_owned()));
            }
        }
    }
}

/// Render one structured node at `indent` (4 spaces per level in text).
fn render_node(node: &Node, indent: u16, func: &SsaFunc, ctx: &mut Ctx, out: &mut Vec<DecompLine>) {
    match node {
        Node::Block(addr) => block_stmt_lines(func, *addr, false, indent, ctx, out),
        Node::Seq(children) => {
            for child in children {
                render_node(child, indent, func, ctx, out);
            }
        }
        Node::If { .. } => render_if(node, "if", indent, func, ctx, out),
        Node::While { cond, body, addr } => {
            out.push(line(
                Some(*addr),
                indent,
                format!("while ({}) {{", ctx.expr(cond, false)),
            ));
            render_node(body, indent + 1, func, ctx, out);
            out.push(line(Some(*addr), indent, "}".to_owned()));
        }
        Node::DoWhile { body, cond, addr } => {
            out.push(line(Some(*addr), indent, "do {".to_owned()));
            render_node(body, indent + 1, func, ctx, out);
            out.push(line(
                Some(*addr),
                indent,
                format!("}} while ({});", ctx.expr(cond, false)),
            ));
        }
        Node::Loop { body, addr } => {
            out.push(line(Some(*addr), indent, "while (1) {".to_owned()));
            render_node(body, indent + 1, func, ctx, out);
            out.push(line(Some(*addr), indent, "}".to_owned()));
        }
        Node::Break => out.push(line(None, indent, "break;".to_owned())),
        Node::Continue => out.push(line(None, indent, "continue;".to_owned())),
        Node::Goto(target) => out.push(line(None, indent, format!("goto L_{target:x};"))),
        // Labels sit at column zero, as in the flat layout.
        Node::Label(target) => out.push(line(Some(*target), 0, format!("L_{target:x}:"))),
        Node::Term(addr) => block_stmt_lines(func, *addr, true, indent, ctx, out),
    }
}

/// Render a simplified SSA function from its structured [`Node`] tree.
pub fn emit_structured(
    func: &SsaFunc,
    node: &Node,
    webs: &Webs,
    types: &TypeMap,
) -> Vec<DecompLine> {
    let mut ctx = build_ctx(func, webs, types);
    // Render the body first so declarations gathered while rendering can
    // precede it, as in the flat layout.
    let mut body: Vec<DecompLine> = Vec::new();
    render_node(node, 1, func, &mut ctx, &mut body);

    let mut lines = vec![
        line(Some(func.entry), 0, ssa_signature(func, types)),
        line(None, 0, "{".to_owned()),
    ];
    for (name, ty) in &ctx.decls {
        lines.push(line(None, 1, format!("{};", decl_text(ty, name))));
    }
    lines.extend(body);
    lines.push(line(None, 0, "}".to_owned()));
    lines
}
