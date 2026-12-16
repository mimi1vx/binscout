//! Basic C type inference over SSA phi webs: width narrowing for
//! zero-extended narrow operands, signedness from comparisons and
//! arithmetic, pointers from load/store addresses, and bool stored
//! conditions.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

use crate::engine::decompile::ir::{BinOp, CallTarget, Cond, Expr, Stmt, Var};
use crate::engine::decompile::protos::Proto;
use crate::engine::decompile::ssa::SsaFunc;
use crate::engine::decompile::{Budget, BudgetExceeded, Resource, Stage};

/// A C type inferred for a variable, parameter, or return value.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum CType {
    /// No value.
    Void,
    /// A stored 1-bit condition.
    Bool,
    /// An integer of `bits` width; `signed` is `Some(true)`/`Some(false)`
    /// on signed/unsigned evidence only, and `None` on conflict or none.
    Int {
        /// Width in bits.
        bits: u16,
        /// Signedness evidence, if unambiguous.
        signed: Option<bool>,
    },
    /// Pointer to the inner type.
    Ptr(Box<CType>),
    /// Code pointer.
    Code,
}

impl CType {
    /// C spelling of this type, without a declarator name.
    ///
    /// A pointer renders as `"<pointee> *"` so a name appends directly,
    /// as in `uint32_t *a1`.
    pub fn render(&self) -> String {
        match self {
            CType::Void => "void".to_owned(),
            CType::Bool => "bool".to_owned(),
            CType::Int { bits, signed } => {
                let bits = if *bits == 0 { 64 } else { *bits };
                if *signed == Some(true) {
                    format!("int{bits}_t")
                } else {
                    format!("uint{bits}_t")
                }
            }
            CType::Ptr(inner) => format!("{} *", inner.render()),
            CType::Code => "code *".to_owned(),
        }
    }

    /// Integer type of `bits` width with no signedness evidence.
    fn uint(bits: u16) -> Self {
        CType::Int { bits, signed: None }
    }
}

/// Inferred types for one function, keyed by phi-web id.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TypeMap {
    /// Type per web id (see [`Webs::of`]).
    pub vars: BTreeMap<u32, CType>,
    /// Parameter types, parallel to `SsaFunc::params`.
    pub params: Vec<CType>,
    /// Combined return type.
    pub ret: CType,
}

/// Union-find over SSA variables: variables joined by phi edges share a
/// web, and every other variable is a singleton web.
#[derive(Debug, Clone, Default)]
pub struct Webs {
    roots: BTreeMap<Var, u32>,
    groups: BTreeMap<u32, Vec<Var>>,
    phi_roots: BTreeSet<u32>,
}

impl Webs {
    /// Webs of `f`: phi webs united, all remaining variables singletons.
    pub fn build(f: &SsaFunc) -> Self {
        let mut uf = UnionFind::new();
        let mut phi_dsts: Vec<Var> = Vec::new();
        for block in f.blocks.values() {
            for stmt in &block.phis {
                if let Stmt::Phi { dst, args } = stmt {
                    for (_, arg) in args {
                        uf.union(dst, arg);
                    }
                    uf.ensure(dst);
                    phi_dsts.push(dst.clone());
                }
            }
        }
        for block in f.blocks.values() {
            for stmt in &block.phis {
                if let Stmt::Phi { dst, args } = stmt {
                    uf.ensure(dst);
                    for (_, arg) in args {
                        uf.ensure(arg);
                    }
                }
            }
            for param in &f.params {
                uf.ensure(param);
            }
            for insn in &block.insns {
                for stmt in &insn.stmts {
                    let mut vars = Vec::new();
                    match stmt {
                        Stmt::Assign { dst, src } => {
                            vars.push(dst.clone());
                            collect_expr_vars(src, &mut vars);
                        }
                        Stmt::Store { addr, value, .. } => {
                            collect_expr_vars(addr, &mut vars);
                            collect_expr_vars(value, &mut vars);
                        }
                        Stmt::Call {
                            target,
                            args,
                            ret,
                            clobbers,
                        } => {
                            if let CallTarget::Indirect(expr) = target {
                                collect_expr_vars(expr, &mut vars);
                            }
                            for arg in args {
                                collect_expr_vars(arg, &mut vars);
                            }
                            if let Some(ret) = ret {
                                vars.push(ret.clone());
                            }
                            vars.extend(clobbers.iter().cloned());
                        }
                        Stmt::CBranch { cond, .. } => collect_expr_vars(cond, &mut vars),
                        Stmt::IndirectJump { addr } => collect_expr_vars(addr, &mut vars),
                        Stmt::Return { value: Some(value) } => collect_expr_vars(value, &mut vars),
                        _ => {}
                    }
                    for var in vars {
                        uf.ensure(&var);
                    }
                }
            }
        }
        let vars: Vec<Var> = uf.index.keys().cloned().collect();
        let mut roots = BTreeMap::new();
        let mut groups: BTreeMap<u32, Vec<Var>> = BTreeMap::new();
        for var in vars {
            let root = uf.find(uf.index[&var]);
            roots.insert(var.clone(), root);
            groups.entry(root).or_default().push(var);
        }
        let phi_roots: BTreeSet<u32> = phi_dsts
            .iter()
            .filter_map(|dst| roots.get(dst).copied())
            .collect();
        Webs {
            roots,
            groups,
            phi_roots,
        }
    }

    /// Web id of `var`, or `u32::MAX` when `var` is not in these webs.
    pub fn of(&self, var: &Var) -> u32 {
        self.roots.get(var).copied().unwrap_or(u32::MAX)
    }

    /// Members per web id, ascending.
    pub fn groups(&self) -> &BTreeMap<u32, Vec<Var>> {
        &self.groups
    }

    /// Web ids that contain a phi destination.
    pub fn phi_roots(&self) -> &BTreeSet<u32> {
        &self.phi_roots
    }
}

/// Union-find over SSA variables, for phi webs.
struct UnionFind {
    index: BTreeMap<Var, u32>,
    parent: Vec<u32>,
}

impl UnionFind {
    fn new() -> Self {
        UnionFind {
            index: BTreeMap::new(),
            parent: Vec::new(),
        }
    }

    fn ensure(&mut self, var: &Var) -> u32 {
        if let Some(&i) = self.index.get(var) {
            return i;
        }
        let i = u32::try_from(self.parent.len()).unwrap_or(u32::MAX);
        self.index.insert(var.clone(), i);
        self.parent.push(i);
        i
    }

    fn find(&mut self, mut i: u32) -> u32 {
        let mut path = Vec::new();
        while self.parent[i as usize] != i {
            path.push(i);
            i = self.parent[i as usize];
        }
        for p in path {
            self.parent[p as usize] = i;
        }
        i
    }

    fn union(&mut self, a: &Var, b: &Var) {
        let (ia, ib) = (self.ensure(a), self.ensure(b));
        let (ra, rb) = (self.find(ia), self.find(ib));
        if ra != rb {
            self.parent[rb as usize] = ra;
        }
    }
}

fn collect_expr_vars(expr: &Expr, vars: &mut Vec<Var>) {
    match expr {
        Expr::Var(var) => vars.push(var.clone()),
        Expr::Const { .. } => {}
        Expr::Load { addr, .. } => collect_expr_vars(addr, vars),
        Expr::Un { a, .. } | Expr::Ext { a, .. } | Expr::Trunc { a, .. } => {
            collect_expr_vars(a, vars)
        }
        Expr::Bin { a, b, .. } | Expr::Cmp { a, b, .. } | Expr::FlagsOf { a, b, .. } => {
            collect_expr_vars(a, vars);
            collect_expr_vars(b, vars);
        }
        Expr::CondOf { flags, .. } => collect_expr_vars(flags, vars),
        Expr::Select { cond, t, f, .. } => {
            collect_expr_vars(cond, vars);
            collect_expr_vars(t, vars);
            collect_expr_vars(f, vars);
        }
        Expr::Intrinsic { args, .. } => {
            for arg in args {
                collect_expr_vars(arg, vars);
            }
        }
    }
}

/// How one occurrence of a variable is consumed, for width narrowing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum UseKind {
    /// Directly under a truncation to this width.
    Trunc(u16),
    /// The returned value itself.
    Return,
    /// A phi argument of the variable's own web.
    Internal,
    /// Anything else.
    Other,
}

/// Per-web constraints collected before resolution.
#[derive(Debug, Clone, Default)]
struct Acc {
    signed_ev: bool,
    unsigned_ev: bool,
    ptr_widths: BTreeSet<u16>,
    candidates: BTreeSet<u16>,
    def_disqualifies: bool,
    has_call_def: bool,
    assign_count: usize,
    bool_all: bool,
    has_entry: bool,
    entry_bad_use: bool,
    uses: Vec<UseKind>,
}

/// What defines one SSA variable.
#[derive(Debug, Clone, Copy)]
enum DefKind {
    Assign,
    Phi,
    Call,
}

/// Base register name of a version, for stack-pointer checks.
fn base_reg_name(var: &Var) -> Option<&str> {
    match var {
        Var::Ssa { base, .. } => base_reg_name(base),
        Var::Reg { name, .. } => Some(name),
        _ => None,
    }
}

fn is_sp(var: &Var) -> bool {
    matches!(base_reg_name(var), Some("rsp" | "esp" | "sp"))
}

/// True when `expr` is a stored condition: a comparison, optionally
/// zero-extended to a storage width.
fn bool_producing(expr: &Expr) -> bool {
    match expr {
        Expr::Cmp { .. } | Expr::CondOf { .. } => true,
        Expr::Ext {
            signed: false, a, ..
        } => bool_producing(a),
        _ => false,
    }
}

/// Width a definition suggests for its web, when it is a narrow value
/// zero-extended into a wider register or a narrow constant. A 64-bit
/// constant fitting in 32 bits is the folded form of the extension, so
/// it suggests 32 as well.
fn narrow_candidate(src: &Expr) -> Option<u16> {
    match src {
        Expr::Ext {
            signed: false,
            bits,
            a,
        } if a.bits() != 0 && a.bits() < *bits => Some(a.bits()),
        Expr::Const { value, bits } => {
            if *bits == 64 {
                u32::try_from(*value).ok().map(|_| 32)
            } else if *bits != 0 {
                Some(*bits)
            } else {
                None
            }
        }
        _ => None,
    }
}

/// Address variable of a load/store address: the variable itself, or a
/// variable plus/minus a constant.
fn addr_var(addr: &Expr) -> Option<&Var> {
    match addr {
        Expr::Var(var) => Some(var),
        Expr::Bin { op, a, b, .. } if matches!(op, BinOp::Add | BinOp::Sub) => match (&**a, &**b) {
            (Expr::Var(var), Expr::Const { .. }) => Some(var),
            (Expr::Const { .. }, Expr::Var(var)) if matches!(op, BinOp::Add) => Some(var),
            _ => None,
        },
        _ => None,
    }
}

/// Constraint collection over one simplified function.
struct Infer<'a> {
    webs: &'a Webs,
    budget: &'a mut Budget,
    accs: BTreeMap<u32, Acc>,
    defs: BTreeMap<Var, DefKind>,
}

impl<'a> Infer<'a> {
    fn spend(&mut self) -> Result<(), BudgetExceeded> {
        self.budget.spend(Stage::Types, Resource::Values, 1)
    }

    fn acc(&mut self, var: &Var) -> Option<&mut Acc> {
        let id = self.webs.of(var);
        if id == u32::MAX {
            return None;
        }
        Some(self.accs.entry(id).or_default())
    }

    fn record_use(&mut self, var: &Var, kind: UseKind) -> Result<(), BudgetExceeded> {
        self.spend()?;
        let defined = self.defs.contains_key(var);
        if let Some(acc) = self.acc(var) {
            if !defined && kind != UseKind::Internal {
                acc.entry_bad_use = true;
            }
            acc.uses.push(kind);
        }
        Ok(())
    }

    fn evidence(&mut self, expr: &Expr, signed: bool) -> Result<(), BudgetExceeded> {
        let var = match expr {
            Expr::Var(var) => Some(var),
            Expr::Trunc { a, .. } => match &**a {
                Expr::Var(var) => Some(var),
                _ => None,
            },
            _ => None,
        };
        if let Some(var) = var {
            self.spend()?;
            if let Some(acc) = self.acc(var) {
                if signed {
                    acc.signed_ev = true;
                } else {
                    acc.unsigned_ev = true;
                }
            }
        }
        Ok(())
    }

    fn pointer_evidence(&mut self, addr: &Expr, bits: u16) -> Result<(), BudgetExceeded> {
        if let Some(var) = addr_var(addr)
            && !is_sp(var)
        {
            self.spend()?;
            if let Some(acc) = self.acc(var) {
                acc.ptr_widths.insert(bits);
            }
        }
        Ok(())
    }

    fn visit(&mut self, expr: &Expr) -> Result<(), BudgetExceeded> {
        match expr {
            Expr::Var(var) => self.record_use(var, UseKind::Other),
            Expr::Const { .. } => Ok(()),
            Expr::Load { addr, bits } => {
                self.pointer_evidence(addr, *bits)?;
                self.visit(addr)
            }
            Expr::Un { a, .. } => self.visit(a),
            Expr::Bin { op, a, b, .. } => {
                match op {
                    BinOp::AShr => self.evidence(a, true)?,
                    BinOp::LShr => self.evidence(a, false)?,
                    BinOp::SDiv | BinOp::SRem => {
                        self.evidence(a, true)?;
                        self.evidence(b, true)?;
                    }
                    BinOp::UDiv | BinOp::URem => {
                        self.evidence(a, false)?;
                        self.evidence(b, false)?;
                    }
                    _ => {}
                }
                self.visit(a)?;
                self.visit(b)
            }
            Expr::Cmp { cc, a, b } => {
                match cc {
                    Cond::Slt | Cond::Sle | Cond::Sgt | Cond::Sge => {
                        self.evidence(a, true)?;
                        self.evidence(b, true)?;
                    }
                    Cond::Ult | Cond::Ule | Cond::Ugt | Cond::Uge => {
                        self.evidence(a, false)?;
                        self.evidence(b, false)?;
                    }
                    _ => {}
                }
                self.visit(a)?;
                self.visit(b)
            }
            Expr::FlagsOf { a, b, .. } => {
                self.visit(a)?;
                self.visit(b)
            }
            Expr::CondOf { flags, .. } => self.visit(flags),
            Expr::Ext { signed, a, .. } => {
                if *signed && let Expr::Var(var) = &**a {
                    self.spend()?;
                    if let Some(acc) = self.acc(var) {
                        acc.signed_ev = true;
                    }
                }
                self.visit(a)
            }
            Expr::Trunc { bits, a } => match &**a {
                Expr::Var(var) => self.record_use(var, UseKind::Trunc(*bits)),
                _ => self.visit(a),
            },
            Expr::Select { cond, t, f, .. } => {
                self.visit(cond)?;
                self.visit(t)?;
                self.visit(f)
            }
            Expr::Intrinsic { args, .. } => {
                for arg in args {
                    self.visit(arg)?;
                }
                Ok(())
            }
        }
    }

    fn visit_stmt(&mut self, stmt: &Stmt) -> Result<(), BudgetExceeded> {
        match stmt {
            Stmt::Assign { src, .. } => self.visit(src),
            Stmt::Store { addr, bits, value } => {
                self.pointer_evidence(addr, *bits)?;
                self.visit(addr)?;
                self.visit(value)
            }
            Stmt::Call { target, args, .. } => {
                if let CallTarget::Indirect(expr) = target {
                    self.visit(expr)?;
                }
                for arg in args {
                    self.visit(arg)?;
                }
                Ok(())
            }
            Stmt::CBranch { cond, .. } => self.visit(cond),
            Stmt::IndirectJump { addr } => self.visit(addr),
            Stmt::Return { value } => match value {
                Some(Expr::Var(var)) => self.record_use(var, UseKind::Return),
                Some(expr) => {
                    self.spend()?;
                    self.visit(expr)
                }
                None => Ok(()),
            },
            Stmt::Phi { .. } | Stmt::Branch { .. } | Stmt::Unlifted { .. } => Ok(()),
        }
    }

    /// Type of one return expression, using already-resolved web types.
    fn expr_type(&self, expr: &Expr, vars: &BTreeMap<u32, CType>) -> CType {
        match expr {
            Expr::Var(var) => vars
                .get(&self.webs.of(var))
                .cloned()
                .unwrap_or_else(|| CType::uint(if var.bits() == 0 { 64 } else { var.bits() })),
            Expr::Const { value, bits } => {
                if *bits == 64 && u32::try_from(*value).is_ok() {
                    CType::uint(32)
                } else if *bits == 0 {
                    CType::uint(64)
                } else {
                    CType::uint(*bits)
                }
            }
            Expr::Load { bits, .. } => CType::uint(*bits),
            Expr::Cmp { .. } | Expr::CondOf { .. } => CType::Bool,
            Expr::Ext { signed, bits, a } => {
                if bool_producing(expr) {
                    CType::Bool
                } else if let Expr::Var(var) = &**a {
                    // The web already carries the narrow width.
                    vars.get(&self.webs.of(var))
                        .cloned()
                        .unwrap_or_else(|| CType::uint(*bits))
                } else if a.bits() != 0 && a.bits() < *bits {
                    CType::Int {
                        bits: a.bits(),
                        signed: (*signed).then_some(true),
                    }
                } else {
                    CType::Int {
                        bits: *bits,
                        signed: (*signed).then_some(true),
                    }
                }
            }
            Expr::Trunc { bits, a } => {
                if let Expr::Var(var) = &**a {
                    vars.get(&self.webs.of(var))
                        .cloned()
                        .unwrap_or_else(|| CType::uint(*bits))
                } else {
                    CType::uint(*bits)
                }
            }
            Expr::Bin { op, bits, .. } => CType::Int {
                bits: *bits,
                signed: matches!(op, BinOp::SDiv | BinOp::SRem | BinOp::AShr).then_some(true),
            },
            Expr::Un { bits, .. } => CType::uint(*bits),
            Expr::Select { bits, .. } | Expr::FlagsOf { bits, .. } => CType::uint(*bits),
            Expr::Intrinsic { bits, .. } => CType::uint(*bits),
        }
    }
}

/// Combine two return-value types; differing signedness drops to unsigned.
fn combine(a: CType, b: CType) -> CType {
    match (a, b) {
        (CType::Void, other) | (other, CType::Void) => other,
        (CType::Bool, CType::Bool) => CType::Bool,
        (
            CType::Int {
                bits: abits,
                signed: asigned,
            },
            CType::Int {
                bits: bbits,
                signed: bsigned,
            },
        ) => CType::Int {
            bits: abits.max(bbits),
            signed: if asigned == bsigned { asigned } else { None },
        },
        (CType::Bool, CType::Int { bits, .. }) | (CType::Int { bits, .. }, CType::Bool) => {
            CType::Int {
                bits: bits.max(1),
                signed: None,
            }
        }
        (CType::Ptr(x), CType::Ptr(y)) => {
            if x == y {
                CType::Ptr(x)
            } else {
                CType::Ptr(Box::new(CType::uint(8)))
            }
        }
        (CType::Code, CType::Code) => CType::Code,
        _ => CType::uint(64),
    }
}

/// Width a web narrows to, if every definition is a narrow value and
/// every use is a matching truncation, the return value, or internal.
fn narrowed_width(acc: &Acc, has_param: bool) -> Option<u16> {
    if acc.candidates.len() == 1
        && !acc.def_disqualifies
        && !acc.has_call_def
        && let Some(&w) = acc.candidates.iter().next()
        && !acc.entry_bad_use
        && acc.uses.iter().all(|u| {
            matches!(u, UseKind::Trunc(x) if *x == w)
                || matches!(u, UseKind::Return | UseKind::Internal)
        })
    {
        return Some(w);
    }
    // A parameter is defined by the caller at full width, so it narrows
    // only on truncation uses alone.
    if has_param && !acc.uses.is_empty() {
        let mut width: Option<u16> = None;
        for u in &acc.uses {
            match u {
                UseKind::Trunc(w) => {
                    if width.is_some_and(|prev| prev != *w) {
                        return None;
                    }
                    width = Some(*w);
                }
                UseKind::Internal => {}
                _ => return None,
            }
        }
        return width;
    }
    None
}

/// Infer a type for every web, parameter, and the return value of `f`.
///
/// # Errors
/// [`BudgetExceeded`] when constraint collection exceeds the value budget.
pub fn infer(
    f: &SsaFunc,
    webs: &Webs,
    budget: &mut Budget,
    protos: &BTreeMap<u64, Proto>,
) -> Result<TypeMap, BudgetExceeded> {
    let mut inf = Infer {
        webs,
        budget,
        accs: BTreeMap::new(),
        defs: BTreeMap::new(),
    };

    // Definitions first, so entry-value uses can be recognised later.
    for block in f.blocks.values() {
        for stmt in &block.phis {
            if let Stmt::Phi { dst, .. } = stmt {
                inf.defs.insert(dst.clone(), DefKind::Phi);
            }
        }
        for insn in &block.insns {
            for stmt in &insn.stmts {
                match stmt {
                    Stmt::Assign { dst, .. } => {
                        inf.defs.insert(dst.clone(), DefKind::Assign);
                    }
                    Stmt::Call { ret, clobbers, .. } => {
                        if let Some(ret) = ret {
                            inf.defs.insert(ret.clone(), DefKind::Call);
                        }
                        for clobber in clobbers {
                            inf.defs.insert(clobber.clone(), DefKind::Call);
                        }
                    }
                    _ => {}
                }
            }
        }
    }
    for (root, members) in webs.groups() {
        let mut acc = Acc {
            bool_all: true,
            ..Acc::default()
        };
        for member in members {
            if !inf.defs.contains_key(member) {
                acc.has_entry = true;
            }
        }
        inf.accs.insert(*root, acc);
    }
    for block in f.blocks.values() {
        for stmt in &block.phis {
            if let Stmt::Phi { dst, args } = stmt {
                for (_, var) in args {
                    let kind = if webs.of(var) == webs.of(dst) {
                        UseKind::Internal
                    } else {
                        UseKind::Other
                    };
                    inf.record_use(var, kind)?;
                }
            }
        }
        for insn in &block.insns {
            for stmt in &insn.stmts {
                if let Stmt::Assign { dst, src } = stmt {
                    inf.spend()?;
                    if let Some(acc) = inf.acc(dst) {
                        acc.assign_count += 1;
                        if !bool_producing(src) {
                            acc.bool_all = false;
                        }
                        match narrow_candidate(src) {
                            Some(w) => {
                                acc.candidates.insert(w);
                            }
                            None => acc.def_disqualifies = true,
                        }
                    }
                }
                if let Stmt::Call { ret, clobbers, .. } = stmt {
                    inf.spend()?;
                    let mut defs = Vec::new();
                    if let Some(ret) = ret {
                        defs.push(ret.clone());
                    }
                    defs.extend(clobbers.iter().cloned());
                    for var in defs {
                        if let Some(acc) = inf.acc(&var) {
                            acc.has_call_def = true;
                            acc.bool_all = false;
                        }
                    }
                }
            }
        }
    }

    // Uses and evidence.
    for block in f.blocks.values() {
        for insn in &block.insns {
            for stmt in &insn.stmts {
                inf.visit_stmt(stmt)?;
            }
        }
    }

    let param_set: BTreeSet<Var> = f.params.iter().cloned().collect();
    let mut vars: BTreeMap<u32, CType> = BTreeMap::new();
    for (root, members) in webs.groups() {
        let acc = inf.accs.get(root).cloned().unwrap_or_default();
        let ty = if !acc.ptr_widths.is_empty() {
            let bits = if acc.ptr_widths.len() == 1 {
                acc.ptr_widths.iter().next().copied().unwrap_or(8)
            } else {
                8
            };
            CType::Ptr(Box::new(CType::uint(bits.max(8))))
        } else if acc.assign_count > 0 && acc.bool_all && !acc.has_call_def && !acc.has_entry {
            CType::Bool
        } else {
            let has_param = members.iter().any(|m| param_set.contains(m));
            let bits = narrowed_width(&acc, has_param).unwrap_or_else(|| {
                let widest = members.iter().map(Var::bits).max().unwrap_or(0);
                if widest == 0 { 64 } else { widest }
            });
            let signed = if acc.signed_ev && acc.unsigned_ev {
                None
            } else if acc.signed_ev {
                Some(true)
            } else if acc.unsigned_ev {
                Some(false)
            } else {
                None
            };
            CType::Int { bits, signed }
        };
        vars.insert(*root, ty);
    }

    let mut params: Vec<CType> = f
        .params
        .iter()
        .map(|param| {
            vars.get(&webs.of(param))
                .cloned()
                .unwrap_or_else(|| CType::uint(if param.bits() == 0 { 64 } else { param.bits() }))
        })
        .collect();

    let mut ret = CType::Void;
    for block in f.blocks.values() {
        for insn in &block.insns {
            for stmt in &insn.stmts {
                if let Stmt::Return { value: Some(expr) } = stmt {
                    inf.spend()?;
                    let ty = inf.expr_type(expr, &vars);
                    ret = combine(ret, ty);
                }
            }
        }
    }

    // Known prototypes override inference for call arguments and results.
    for block in f.blocks.values() {
        for insn in &block.insns {
            for stmt in &insn.stmts {
                if let Stmt::Call {
                    target: CallTarget::Direct(target),
                    args,
                    ret: ret_var,
                    ..
                } = stmt
                    && let Some(proto) = protos.get(target)
                {
                    for (i, arg) in args.iter().enumerate() {
                        if let Expr::Var(var) = arg
                            && let Some(ty) = proto.params.get(i)
                        {
                            vars.insert(webs.of(var), ty.clone());
                        }
                    }
                    if let Some(var) = ret_var
                        && proto.ret != CType::Void
                    {
                        vars.insert(webs.of(var), proto.ret.clone());
                    }
                }
            }
        }
    }
    if let Some(own) = protos.get(&f.entry) {
        for (i, param) in f.params.iter().enumerate() {
            if let Some(ty) = own.params.get(i) {
                vars.insert(webs.of(param), ty.clone());
            }
        }
        params = own.params.clone();
        ret = own.ret.clone();
    }

    Ok(TypeMap { vars, params, ret })
}
