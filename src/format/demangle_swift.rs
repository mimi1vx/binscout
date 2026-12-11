//! Ported from sai2fast/zword @ 677004211c47316c364cd8c55f1bbac34f1e187e
//! under Apache-2.0. See `THIRD-PARTY-NOTICES.md`.
//!
//! Swift symbol and type-name demangling (`$s`, `_$s`, `$S`, `_$S`, `_T0`).
//!
//! The grammar is `docs/ABI/Mangling.rst` of the Swift repository. Like the
//! reference demangler, this is a postfix stack machine: operands
//! (identifiers, types, lists) are pushed and an operator character pops
//! what it combines. Identifiers and nominal types are recorded as
//! substitutions (`A` + index); identifiers with word substitutions
//! (`0` + letters) reuse words of earlier identifiers.
//!
//! Covered: modules, nominal types (class, struct, enum, protocol, type
//! alias), bound generics, tuples, function types (throws, async, escaping,
//! blocks, C functions), metatypes, existentials, builtin types, generic
//! parameters and simple generic signatures, functions, methods,
//! initializers and deinitializers, variables, subscripts and their
//! accessors, closures, static members, private and local names, protocol
//! conformances, protocol witnesses, dispatch thunks, method descriptors,
//! `@objc` / `@nonobjc` / `dynamic` thunks, metadata and witness-table
//! symbols, and symbolic references in reflection type names.
//!
//! Anything else gives [`Demangled::Partial`] with the raw name: the
//! demangler never returns text for a production it did not decode.

use std::rc::Rc;

/// Longest symbol demangled.
pub const MAX_SYMBOL_BYTES: usize = 4_096;
/// Nodes one symbol may create.
const MAX_NODES: usize = 16_384;
/// Deepest node tree printed.
const MAX_PRINT_DEPTH: usize = 96;
/// Height of a node tree. Nodes are built bottom-up from a postfix name, so
/// a 4,096-byte name can chain thousands of them; a tree that deep is
/// walked recursively when generic arguments are bound to nested types and
/// again when it is dropped, a few thousand frames on a 2 MiB worker stack.
/// Nothing deeper than `MAX_PRINT_DEPTH` prints, so this refuses no name
/// that demangled before.
const MAX_NODE_HEIGHT: u32 = 256;
/// Words remembered for word substitutions (the format's limit).
const MAX_WORDS: usize = 26;
/// Longest printed text.
const MAX_TEXT: usize = 8_192;

/// The outcome of demangling one name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Demangled {
    /// Every production was decoded.
    Full(String),
    /// The name is a Swift name, but some production was not decoded. The
    /// raw name is kept; the reason names the first unknown production.
    Partial {
        /// The raw name, kept verbatim.
        raw: String,
        /// The first production that was not decoded.
        reason: String,
    },
    /// Not a Swift-mangled name.
    NotSwift,
}

impl Demangled {
    /// The demangled text for [`Demangled::Full`], else `None`.
    pub fn text(&self) -> Option<&str> {
        match self {
            Demangled::Full(text) => Some(text),
            _ => None,
        }
    }

    /// Label used in responses: `swift`, `swift_partial` or `none`.
    pub fn state(&self) -> &'static str {
        match self {
            Demangled::Full(_) => "swift",
            Demangled::Partial { .. } => "swift_partial",
            Demangled::NotSwift => "none",
        }
    }
}

/// The mangling payload of a Swift symbol, without its prefix.
fn payload(name: &str) -> Option<&str> {
    let name = name.strip_prefix('_').unwrap_or(name);
    for prefix in ["$s", "$S", "$e", "T0"] {
        if let Some(rest) = name.strip_prefix(prefix) {
            return Some(rest);
        }
    }
    None
}

/// Whether `name` carries a Swift mangling prefix.
pub fn is_swift_symbol(name: &str) -> bool {
    payload(name).is_some_and(|rest| !rest.is_empty())
}

/// Demangle a Swift symbol name.
pub fn demangle(name: &str) -> Demangled {
    let Some(rest) = payload(name) else {
        return Demangled::NotSwift;
    };
    if rest.is_empty() {
        return Demangled::NotSwift;
    }
    if name.len() > MAX_SYMBOL_BYTES {
        return partial(name, "symbol exceeds the demangling limit");
    }
    let mut machine = Machine::new(rest.as_bytes(), None);
    match machine.symbol() {
        Ok(text) => Demangled::Full(text),
        Err(reason) => partial(name, &reason),
    }
}

/// A resolver of symbolic references in reflection type names: the
/// reference kind byte and the address it points to, to the qualified
/// name of the context there.
pub type SymbolicResolver<'a> = &'a dyn Fn(u8, u64) -> Option<String>;

/// Demangle a mangled type name as stored in Swift reflection metadata
/// (no prefix). `bytes` may contain symbolic references (a control byte
/// and a 32-bit offset, or a pointer-sized payload); `address` is where the
/// first byte is, so relative references can be resolved by `resolver`.
pub fn demangle_type(
    bytes: &[u8],
    address: u64,
    resolver: Option<SymbolicResolver<'_>>,
) -> Demangled {
    let raw = String::from_utf8_lossy(bytes).into_owned();
    if bytes.is_empty() {
        return Demangled::NotSwift;
    }
    if bytes.len() > MAX_SYMBOL_BYTES {
        return partial(&raw, "type name exceeds the demangling limit");
    }
    let mut machine = Machine::new(bytes, resolver.map(|r| (r, address)));
    match machine.type_only() {
        Ok(text) => Demangled::Full(text),
        Err(reason) => partial(&raw, &reason),
    }
}

/// Length of a mangled type name starting at `bytes[0]`: up to the NUL,
/// skipping the payloads of symbolic references (which may hold zeros).
pub fn mangled_name_length(bytes: &[u8]) -> Option<usize> {
    let mut at = 0;
    while at < bytes.len() {
        match bytes[at] {
            0 => return Some(at),
            0x01..=0x17 => at += 5,
            0x18..=0x1f => at += 9,
            _ => at += 1,
        }
    }
    None
}

fn partial(raw: &str, reason: &str) -> Demangled {
    Demangled::Partial {
        raw: raw.to_owned(),
        reason: reason.to_owned(),
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum K {
    Module,
    Identifier,
    PrivateDeclName,
    LocalDeclName,
    Type,
    Class,
    Structure,
    Enum,
    Protocol,
    TypeAlias,
    Extension,
    BoundGeneric,
    TypeList,
    Tuple,
    TupleElement,
    FunctionType,
    NoEscapeFunctionType,
    ObjCBlock,
    CFunctionPointer,
    ArgumentTuple,
    ReturnType,
    Throws,
    Async,
    Sendable,
    Function,
    Allocator,
    Constructor,
    Deallocator,
    Destructor,
    IVarInitializer,
    IVarDestroyer,
    Variable,
    Subscript,
    Accessor,
    Static,
    ExplicitClosure,
    ImplicitClosure,
    DefaultArgument,
    LabelList,
    FirstElementMarker,
    EmptyList,
    VariadicMarker,
    InOut,
    Owned,
    Shared,
    Metatype,
    ExistentialMetatype,
    ProtocolList,
    ProtocolListWithAnyObject,
    Builtin,
    GenericParam,
    GenericSignature,
    Requirement,
    DependentGenericType,
    /// `base.Name`: an associated type of a dependent base.
    DependentMemberType,
    Conformance,
    Number,
    /// A prefix wrapper: text is printed before the child.
    Wrapper,
    /// A function attribute (`@objc`, `dynamic`, dispatch thunk, ...).
    Attribute,
    SymbolicName,
}

#[derive(Debug)]
struct Node {
    kind: K,
    text: Option<Rc<str>>,
    index: u64,
    depth: u64,
    /// Levels below and including this node (`MAX_NODE_HEIGHT`).
    height: u32,
    children: Vec<Rc<Node>>,
}

type N = Rc<Node>;

fn is_decl_name(node: &Node) -> bool {
    matches!(
        node.kind,
        K::Identifier | K::PrivateDeclName | K::LocalDeclName
    )
}

fn is_context(node: &Node) -> bool {
    matches!(
        node.kind,
        K::Module
            | K::Class
            | K::Structure
            | K::Enum
            | K::Protocol
            | K::TypeAlias
            | K::Extension
            | K::Function
            | K::Allocator
            | K::Constructor
            | K::Variable
            | K::Subscript
            | K::Accessor
            | K::ExplicitClosure
            | K::ImplicitClosure
            | K::Static
            | K::DefaultArgument
            | K::SymbolicName
    )
}

fn is_entity(node: &Node) -> bool {
    node.kind == K::Type || is_context(node) && node.kind != K::Module
}

struct Machine<'a> {
    text: &'a [u8],
    pos: usize,
    stack: Vec<N>,
    substitutions: Vec<N>,
    words: Vec<Rc<str>>,
    nodes: usize,
    resolver: Option<(SymbolicResolver<'a>, u64)>,
}

type R<T> = Result<T, String>;

impl<'a> Machine<'a> {
    fn new(text: &'a [u8], resolver: Option<(SymbolicResolver<'a>, u64)>) -> Self {
        Self {
            text,
            pos: 0,
            stack: Vec::new(),
            substitutions: Vec::new(),
            words: Vec::new(),
            nodes: 0,
            resolver,
        }
    }

    fn node(&mut self, kind: K, text: Option<&str>, children: Vec<N>) -> R<N> {
        self.nodes += 1;
        if self.nodes > MAX_NODES {
            return Err("node limit reached".into());
        }
        let height = 1 + children.iter().map(|child| child.height).max().unwrap_or(0);
        if height > MAX_NODE_HEIGHT {
            return Err("name nests too deeply".into());
        }
        Ok(Rc::new(Node {
            kind,
            text: text.map(Rc::from),
            index: 0,
            depth: 0,
            height,
            children,
        }))
    }

    /// Count `count` more stack entries against the node cap before they are
    /// pushed, so repeat counts cannot expand far past what the cap allows.
    fn charge(&mut self, count: u64) -> R<()> {
        let count = usize::try_from(count).map_err(|_| "node limit reached")?;
        self.nodes = self.nodes.saturating_add(count);
        if self.nodes > MAX_NODES {
            return Err("node limit reached".into());
        }
        Ok(())
    }

    fn number(&mut self, kind: K, index: u64, depth: u64) -> R<N> {
        self.nodes += 1;
        Ok(Rc::new(Node {
            kind,
            text: None,
            index,
            depth,
            height: 1,
            children: Vec::new(),
        }))
    }

    fn ty(&mut self, child: N) -> R<N> {
        self.node(K::Type, None, vec![child])
    }

    fn peek(&self) -> Option<u8> {
        self.text.get(self.pos).copied()
    }

    fn next(&mut self) -> Option<u8> {
        let c = self.peek()?;
        self.pos += 1;
        Some(c)
    }

    fn next_if(&mut self, c: u8) -> bool {
        if self.peek() == Some(c) {
            self.pos += 1;
            true
        } else {
            false
        }
    }

    fn push(&mut self, node: N) {
        #[cfg(test)]
        tests_support::PUSHES.with(|pushes| pushes.set(pushes.get() + 1));
        self.stack.push(node);
    }

    fn pop(&mut self) -> Option<N> {
        self.stack.pop()
    }

    fn pop_kind(&mut self, kind: K) -> Option<N> {
        if self.stack.last()?.kind == kind {
            self.stack.pop()
        } else {
            None
        }
    }

    fn pop_if(&mut self, test: impl Fn(&Node) -> bool) -> Option<N> {
        if test(self.stack.last()?) {
            self.stack.pop()
        } else {
            None
        }
    }

    fn natural(&mut self) -> Option<u64> {
        if !self.peek()?.is_ascii_digit() {
            return None;
        }
        let mut value: u64 = 0;
        while let Some(c) = self.peek().filter(u8::is_ascii_digit) {
            value = value.checked_mul(10)?.checked_add(u64::from(c - b'0'))?;
            self.pos += 1;
        }
        Some(value)
    }

    /// `index ::= '_' | NATURAL '_'` (N+1).
    fn index(&mut self) -> R<u64> {
        if self.next_if(b'_') {
            return Ok(0);
        }
        let value = self.natural().ok_or("bad index")?;
        if !self.next_if(b'_') {
            return Err("unterminated index".into());
        }
        value.checked_add(1).ok_or_else(|| "index overflow".into())
    }

    fn symbol(&mut self) -> R<String> {
        self.operators()?;
        let mut attributes = Vec::new();
        while let Some(attribute) = self.pop_kind(K::Attribute) {
            attributes.push(attribute);
        }
        if self.stack.len() != 1 {
            return Err(format!(
                "{} top-level nodes after decoding",
                self.stack.len()
            ));
        }
        let entity = self.pop().ok_or("nothing decoded")?;
        let entity = match entity.kind {
            K::Type => entity.children[0].clone(),
            _ => entity,
        };
        let mut out = String::new();
        for attribute in attributes.iter().rev() {
            out.push_str(attribute.text.as_deref().unwrap_or(""));
        }
        let mut printer = Printer::default();
        printer.node(&entity, 0)?;
        out.push_str(&printer.out);
        if self.pos < self.text.len() {
            let suffix = std::str::from_utf8(&self.text[self.pos..]).map_err(|_| "bad suffix")?;
            out.push_str(&format!(" with unmangled suffix {suffix:?}"));
        }
        if out.len() > MAX_TEXT {
            return Err("demangled text exceeds the limit".into());
        }
        Ok(out)
    }

    fn type_only(&mut self) -> R<String> {
        self.operators()?;
        if self.pos != self.text.len() {
            return Err("trailing bytes after the type".into());
        }
        if self.stack.len() != 1 || self.stack[0].kind != K::Type {
            return Err("the name is not one type".into());
        }
        let mut printer = Printer::default();
        printer.node(&self.stack[0].clone(), 0)?;
        Ok(printer.out)
    }

    /// Run operators until the text ends or a suffix (`.`) starts.
    fn operators(&mut self) -> R<()> {
        while let Some(c) = self.peek() {
            if c == b'.' {
                break;
            }
            let node = self.operator()?;
            self.push(node);
        }
        Ok(())
    }

    fn operator(&mut self) -> R<N> {
        let c = self.next().ok_or("unexpected end")?;
        match c {
            0x01..=0x17 => self.symbolic(c, 4),
            0x18..=0x1f => self.symbolic(c, 8),
            b'0'..=b'9' => {
                self.pos -= 1;
                self.identifier()
            }
            b'A' => self.multi_substitution(),
            b'B' => self.builtin(),
            b'C' => self.nominal(K::Class),
            b'V' => self.nominal(K::Structure),
            b'O' => self.nominal(K::Enum),
            b'P' => self.nominal(K::Protocol),
            b'a' => self.nominal(K::TypeAlias),
            b'E' => self.extension(),
            b'F' => self.plain_function(),
            b'G' => self.bound_generic(),
            b'K' => self.node(K::Throws, None, vec![]),
            b'L' => self.local_name(),
            b'M' => self.metadata(),
            // `global ::= type 'N'`: type metadata (address point).
            b'N' => {
                let ty = self.pop_kind(K::Type).ok_or("type metadata without type")?;
                self.wrapper("type metadata for ", ty)
            }
            b'S' => self.standard_substitution(),
            b'T' => self.thunk(),
            b'W' => self.witness(),
            b'X' => self.special_type(),
            b'Y' => match self.next() {
                Some(b'a') => self.node(K::Async, None, vec![]),
                Some(b'b') => self.node(K::Sendable, None, vec![]),
                _ => Err("unknown Y production".into()),
            },
            b'Z' => {
                let entity = self.pop_if(is_entity).ok_or("static without entity")?;
                self.node(K::Static, None, vec![entity])
            }
            b'_' => self.node(K::FirstElementMarker, None, vec![]),
            b'o' => self.operator_identifier(),
            b'Q' => self.archetype(),
            b'r' => self.generic_signature_with_counts(),
            b'w' => self.value_witness(),
            b'c' => self.function_type(K::FunctionType),
            b'd' => self.node(K::VariadicMarker, None, vec![]),
            b'f' => self.function_entity(),
            b'h' => self.wrap_type(K::Shared),
            b'i' => self.subscript(),
            b'l' => self.generic_signature(),
            b'm' => self.wrap_type(K::Metatype),
            b'n' => self.wrap_type(K::Owned),
            b'p' => {
                let list = self.protocol_list()?;
                self.ty(list)
            }
            b'q' => {
                let (depth, index) = self.generic_param_index()?;
                let param = self.number(K::GenericParam, index, depth)?;
                self.ty(param)
            }
            b'R' => self.requirement(),
            b's' => self.node(K::Module, Some("Swift"), vec![]),
            b't' => self.tuple(),
            b'u' => {
                let ty = self.pop_kind(K::Type).ok_or("u without type")?;
                let sig = self
                    .pop_kind(K::GenericSignature)
                    .ok_or("u without signature")?;
                let dependent = self.node(K::DependentGenericType, None, vec![sig, ty])?;
                self.ty(dependent)
            }
            b'v' => {
                let variable = self.entity(K::Variable)?;
                self.accessor(variable)
            }
            b'x' => {
                let param = self.number(K::GenericParam, 0, 0)?;
                self.ty(param)
            }
            b'y' => self.node(K::EmptyList, None, vec![]),
            b'z' => self.wrap_type(K::InOut),
            other => Err(format!("unknown operator {:?}", other as char)),
        }
    }

    fn symbolic(&mut self, kind: u8, width: usize) -> R<N> {
        let start = self.pos;
        let payload = self
            .text
            .get(start..start + width)
            .ok_or("truncated symbolic reference")?;
        self.pos += width;
        let (resolver, base) = self
            .resolver
            .ok_or("symbolic reference without a resolver")?;
        if width != 4 {
            return Err("absolute symbolic references are not resolved".into());
        }
        let offset = i32::from_le_bytes(payload.try_into().map_err(|_| "bad payload")?);
        let field = base + start as u64;
        let target = field
            .checked_add_signed(i64::from(offset))
            .ok_or("symbolic reference overflows")?;
        let name = resolver(kind, target)
            .ok_or_else(|| format!("unresolved symbolic reference {kind:#x} to {target:#x}"))?;
        let node = self.node(K::SymbolicName, Some(&name), vec![])?;
        let ty = self.ty(node)?;
        self.substitutions.push(ty.clone());
        Ok(ty)
    }

    fn identifier(&mut self) -> R<N> {
        let mut with_words = false;
        if self.peek() == Some(b'0') {
            self.pos += 1;
            if self.peek() == Some(b'0') {
                return Err("punycode identifiers are not decoded".into());
            }
            with_words = true;
        }
        let mut out = String::new();
        loop {
            while with_words && self.peek().is_some_and(|c| c.is_ascii_alphabetic()) {
                let c = self.next().ok_or("end")?;
                let index = if c.is_ascii_lowercase() {
                    (c - b'a') as usize
                } else {
                    with_words = false;
                    (c - b'A') as usize
                };
                let word = self
                    .words
                    .get(index)
                    .ok_or("word substitution out of range")?;
                out.push_str(word);
            }
            if self.next_if(b'0') {
                break;
            }
            let count = self.natural().ok_or("identifier without length")? as usize;
            if count == 0 {
                return Err("empty identifier".into());
            }
            let end = self.pos.checked_add(count).ok_or("overflow")?;
            let slice = self
                .text
                .get(self.pos..end)
                .ok_or("identifier past the end")?;
            let slice = std::str::from_utf8(slice).map_err(|_| "identifier is not UTF-8")?;
            out.push_str(slice);
            self.add_words(slice);
            self.pos = end;
            if !with_words {
                break;
            }
        }
        if out.is_empty() {
            return Err("empty identifier".into());
        }
        let node = self.node(K::Identifier, Some(&out), vec![])?;
        self.substitutions.push(node.clone());
        Ok(node)
    }

    fn add_words(&mut self, slice: &str) {
        let bytes = slice.as_bytes();
        let mut start: Option<usize> = None;
        for index in 0..=bytes.len() {
            let c = bytes.get(index).copied().unwrap_or(0);
            if let Some(begin) = start {
                let previous = bytes[index - 1];
                let end = c == b'_'
                    || c == 0
                    || (!previous.is_ascii_uppercase() && c.is_ascii_uppercase());
                if end {
                    if index - begin >= 2 && self.words.len() < MAX_WORDS {
                        self.words.push(Rc::from(&slice[begin..index]));
                    }
                    start = None;
                }
            }
            if start.is_none() && !c.is_ascii_digit() && c != b'_' && c != 0 {
                start = Some(index);
            }
        }
    }

    fn multi_substitution(&mut self) -> R<N> {
        let mut repeat: Option<u64> = None;
        loop {
            let c = self.next().ok_or("unterminated substitution")?;
            if c.is_ascii_lowercase() {
                let node = self.substitution((c - b'a') as u64)?;
                self.charge(repeat.unwrap_or(1).saturating_sub(1))?;
                for _ in 1..repeat.unwrap_or(1) {
                    self.push(node.clone());
                }
                self.push(node);
                repeat = None;
                continue;
            }
            if c.is_ascii_uppercase() {
                let node = self.substitution((c - b'A') as u64)?;
                self.charge(repeat.unwrap_or(1).saturating_sub(1))?;
                for _ in 1..repeat.unwrap_or(1) {
                    self.push(node.clone());
                }
                return Ok(node);
            }
            if c == b'_' {
                let index = repeat.map_or(Some(26), |n| n.checked_add(27));
                return self.substitution(index.ok_or("overflow")?);
            }
            self.pos -= 1;
            let count = self.natural().ok_or("bad substitution")?;
            if count > 2048 {
                return Err("substitution repeat too large".into());
            }
            repeat = Some(count);
        }
    }

    fn substitution(&self, index: u64) -> R<N> {
        self.substitutions
            .get(index as usize)
            .cloned()
            .ok_or_else(|| format!("substitution {index} out of range"))
    }

    fn standard_substitution(&mut self) -> R<N> {
        match self.peek() {
            Some(b'o') => {
                self.pos += 1;
                return self.node(K::Module, Some("__C"), vec![]);
            }
            Some(b'C') => {
                self.pos += 1;
                return self.node(K::Module, Some("__C_Synthesized"), vec![]);
            }
            Some(b'g') => {
                self.pos += 1;
                let inner = self.pop_kind(K::Type).ok_or("Sg without type")?;
                let optional = self.swift_type(K::Enum, "Optional")?;
                let list = self.node(K::TypeList, None, vec![inner])?;
                let bound = self.node(K::BoundGeneric, None, vec![optional, list])?;
                let ty = self.ty(bound)?;
                self.substitutions.push(ty.clone());
                return Ok(ty);
            }
            _ => {}
        }
        let repeat = self.natural().unwrap_or(1);
        if repeat > 2048 {
            return Err("standard substitution repeat too large".into());
        }
        let (kind, name) = if self.next_if(b'c') {
            let c = self.next().ok_or("unterminated Sc substitution")?;
            concurrency_type(c)
                .ok_or_else(|| format!("unknown concurrency standard type Sc{}", c as char))?
        } else {
            let c = self.next().ok_or("unterminated standard substitution")?;
            standard_type(c).ok_or_else(|| format!("unknown standard type S{}", c as char))?
        };
        let node = self.swift_type(kind, name)?;
        self.charge(repeat.saturating_sub(1))?;
        for _ in 1..repeat {
            self.push(node.clone());
        }
        Ok(node)
    }

    fn swift_type(&mut self, kind: K, name: &str) -> R<N> {
        let module = self.node(K::Module, Some("Swift"), vec![])?;
        let ident = self.node(K::Identifier, Some(name), vec![])?;
        let nominal = self.node(kind, None, vec![module, ident])?;
        self.ty(nominal)
    }

    fn builtin(&mut self) -> R<N> {
        let name = match self.next() {
            Some(b'b') => "Builtin.BridgeObject".to_owned(),
            Some(b'o') => "Builtin.NativeObject".to_owned(),
            Some(b'O') => "Builtin.UnknownObject".to_owned(),
            Some(b'p') => "Builtin.RawPointer".to_owned(),
            Some(b'w') => "Builtin.Word".to_owned(),
            Some(b'B') => "Builtin.UnsafeValueBuffer".to_owned(),
            Some(b'D') => "Builtin.DefaultActorStorage".to_owned(),
            Some(b'e') => "Builtin.Executor".to_owned(),
            Some(b'j') => "Builtin.Job".to_owned(),
            Some(b'i') => {
                let bits = self.index()?.checked_sub(1).ok_or("bad width")?;
                format!("Builtin.Int{bits}")
            }
            Some(b'f') => {
                let bits = self.index()?.checked_sub(1).ok_or("bad width")?;
                format!("Builtin.FPIEEE{bits}")
            }
            _ => return Err("unknown builtin type".into()),
        };
        let node = self.node(K::Builtin, Some(&name), vec![])?;
        self.ty(node)
    }

    fn pop_module(&mut self) -> Option<N> {
        if let Some(ident) = self.pop_kind(K::Identifier) {
            return Some(Rc::new(Node {
                kind: K::Module,
                text: ident.text.clone(),
                index: 0,
                depth: 0,
                height: 1,
                children: Vec::new(),
            }));
        }
        self.pop_kind(K::Module)
    }

    fn pop_context(&mut self) -> R<N> {
        if let Some(module) = self.pop_module() {
            return Ok(module);
        }
        if let Some(ty) = self.pop_kind(K::Type) {
            let child = ty.children.first().ok_or("empty type")?.clone();
            if !is_context(&child) {
                return Err("type is not a context".into());
            }
            return Ok(child);
        }
        self.pop_if(is_context)
            .ok_or_else(|| "missing context".into())
    }

    fn nominal(&mut self, kind: K) -> R<N> {
        let name = self
            .pop_if(is_decl_name)
            .ok_or("nominal type without name")?;
        let context = self.pop_context()?;
        let nominal = self.node(kind, None, vec![context, name])?;
        let ty = self.ty(nominal)?;
        self.substitutions.push(ty.clone());
        Ok(ty)
    }

    fn extension(&mut self) -> R<N> {
        let signature = self.pop_kind(K::GenericSignature);
        let module = self.pop_module().ok_or("extension without module")?;
        let ty = self.pop_kind(K::Type).ok_or("extension without type")?;
        let mut children = vec![module, ty.children[0].clone()];
        children.extend(signature);
        self.node(K::Extension, None, children)
    }

    fn local_name(&mut self) -> R<N> {
        if self.next_if(b'L') {
            let discriminator = self
                .pop_kind(K::Identifier)
                .ok_or("LL without discriminator")?;
            let name = self.pop_if(is_decl_name).ok_or("LL without name")?;
            return self.node(K::PrivateDeclName, None, vec![name, discriminator]);
        }
        if self.peek().is_some_and(|c| c.is_ascii_alphabetic()) {
            return Err("related entity names are not decoded".into());
        }
        let index = self.index()?;
        let number = self.number(K::Number, index, 0)?;
        let name = self.pop_if(is_decl_name).ok_or("L without name")?;
        self.node(K::LocalDeclName, None, vec![name, number])
    }

    fn bound_generic(&mut self) -> R<N> {
        let mut lists = Vec::new();
        loop {
            let mut types = Vec::new();
            while let Some(ty) = self.pop_kind(K::Type) {
                types.push(ty);
            }
            types.reverse();
            lists.push(types);
            if self.pop_kind(K::EmptyList).is_some() {
                break;
            }
            if self.pop_kind(K::FirstElementMarker).is_none() {
                return Err("bound generic argument list is not terminated".into());
            }
        }
        let base = self
            .pop_kind(K::Type)
            .ok_or("bound generic without base type")?;
        let nominal = base.children.first().ok_or("empty type")?.clone();
        let bound = if lists.len() == 1 {
            let args = lists.pop().unwrap_or_default();
            let list = self.node(K::TypeList, None, args)?;
            self.node(K::BoundGeneric, None, vec![base, list])?
        } else {
            // Lists run innermost first; outer types take the later lists.
            self.bind_nested(nominal, &lists, 0)?
        };
        let ty = self.ty(bound)?;
        self.substitutions.push(ty.clone());
        Ok(ty)
    }

    /// Apply generic argument lists from `index` to `nominal` and its parents.
    fn bind_nested(&mut self, nominal: N, lists: &[Vec<N>], index: usize) -> R<N> {
        let args = lists
            .get(index)
            .ok_or("more generic levels than argument lists")?;
        let consumes = !matches!(
            nominal.kind,
            K::Variable
                | K::Subscript
                | K::ImplicitClosure
                | K::ExplicitClosure
                | K::DefaultArgument
                | K::Static
                | K::Module
        );
        let next = index + usize::from(consumes);
        let mut nominal = nominal;
        if next < lists.len()
            && let Some(context) = nominal.children.first().cloned()
        {
            let parent = if context.kind == K::Extension {
                let extended = context.children.get(1).ok_or("empty extension")?.clone();
                let bound = self.bind_nested(extended, lists, next)?;
                let mut children = vec![context.children[0].clone(), bound];
                children.extend(context.children.iter().skip(2).cloned());
                self.node(K::Extension, None, children)?
            } else {
                self.bind_nested(context, lists, next)?
            };
            let mut children = vec![parent];
            children.extend(nominal.children.iter().skip(1).cloned());
            nominal = self.node(nominal.kind, nominal.text.as_deref(), children)?;
        }
        if !consumes || args.is_empty() {
            return Ok(nominal);
        }
        let base = self.ty(nominal)?;
        let list = self.node(K::TypeList, None, args.clone())?;
        self.node(K::BoundGeneric, None, vec![base, list])
    }

    fn tuple(&mut self) -> R<N> {
        let mut elements = Vec::new();
        if self.pop_kind(K::EmptyList).is_none() {
            loop {
                let first = self.pop_kind(K::FirstElementMarker).is_some();
                let variadic = self.pop_kind(K::VariadicMarker);
                let label = self.pop_kind(K::Identifier);
                let ty = self.pop_kind(K::Type).ok_or("tuple element without type")?;
                let mut children = vec![ty];
                if let Some(label) = label {
                    children.push(label);
                }
                let mut element = self.node(K::TupleElement, None, children)?;
                if variadic.is_some() {
                    element = self.node(K::TupleElement, Some("..."), vec![element])?;
                }
                elements.push(element);
                if first {
                    break;
                }
                if self.stack.is_empty() {
                    return Err("tuple without first element marker".into());
                }
            }
            elements.reverse();
        }
        let tuple = self.node(K::Tuple, None, elements)?;
        self.ty(tuple)
    }

    fn function_params(&mut self, kind: K) -> R<N> {
        let params = if self.pop_kind(K::EmptyList).is_some() {
            let tuple = self.node(K::Tuple, None, vec![])?;
            self.ty(tuple)?
        } else {
            self.pop_kind(K::Type)
                .ok_or("function without parameter type")?
        };
        self.node(kind, None, vec![params])
    }

    fn function_type(&mut self, kind: K) -> R<N> {
        // Flags are mangled after the parameters, so they are on top.
        let mut flags = Vec::new();
        loop {
            if let Some(node) = self.pop_kind(K::Throws) {
                flags.push(node);
            } else if let Some(node) = self.pop_kind(K::Async) {
                flags.push(node);
            } else if let Some(node) = self.pop_kind(K::Sendable) {
                flags.push(node);
            } else {
                break;
            }
        }
        let args = self.function_params(K::ArgumentTuple)?;
        let ret = self.function_params(K::ReturnType)?;
        let mut children = vec![args, ret];
        children.extend(flags);
        let function = self.node(kind, None, children)?;
        self.ty(function)
    }

    fn special_type(&mut self) -> R<N> {
        match self.next() {
            Some(b'E') => self.function_type(K::NoEscapeFunctionType),
            Some(b'B') => self.function_type(K::ObjCBlock),
            Some(b'C') => self.function_type(K::CFunctionPointer),
            Some(b'l') => {
                let list = self.protocol_list()?;
                let any = self.node(K::ProtocolListWithAnyObject, None, vec![list])?;
                self.ty(any)
            }
            Some(b'p') => self.wrap_type(K::ExistentialMetatype),
            _ => Err("unknown X production".into()),
        }
    }

    fn wrap_type(&mut self, kind: K) -> R<N> {
        let ty = self.pop_kind(K::Type).ok_or("type operator without type")?;
        let node = self.node(kind, None, vec![ty])?;
        self.ty(node)
    }

    fn pop_protocol(&mut self) -> R<N> {
        if let Some(ty) = self.pop_kind(K::Type) {
            let child = ty.children.first().ok_or("empty type")?;
            if matches!(child.kind, K::Protocol | K::SymbolicName) {
                return Ok(child.clone());
            }
            return Err("expected a protocol".into());
        }
        let name = self.pop_if(is_decl_name).ok_or("protocol without name")?;
        let context = self.pop_context()?;
        self.node(K::Protocol, None, vec![context, name])
    }

    fn protocol_list(&mut self) -> R<N> {
        let mut protocols = Vec::new();
        if self.pop_kind(K::EmptyList).is_none() {
            loop {
                let first = self.pop_kind(K::FirstElementMarker).is_some();
                protocols.push(self.pop_protocol()?);
                if first {
                    break;
                }
                if self.stack.is_empty() {
                    return Err("protocol list without first element marker".into());
                }
            }
            protocols.reverse();
        }
        self.node(K::ProtocolList, None, protocols)
    }

    fn generic_param_index(&mut self) -> R<(u64, u64)> {
        if self.next_if(b'd') {
            let depth = self.index()?.checked_add(1).ok_or("overflow")?;
            let index = self.index()?;
            return Ok((depth, index));
        }
        if self.next_if(b'z') {
            return Ok((0, 0));
        }
        let index = self.index()?.checked_add(1).ok_or("overflow")?;
        Ok((0, index))
    }

    /// `R` generic requirements (Mangling.rst `requirement`).
    fn requirement(&mut self) -> R<N> {
        #[derive(PartialEq)]
        enum Subject {
            Generic,
            Assoc,
            Compound,
            Substitution,
        }
        #[derive(PartialEq)]
        enum Constraint {
            Protocol,
            BaseClass,
            SameType,
            SameShape,
            Layout,
            PackMarker,
        }
        use Constraint::*;
        use Subject::*;
        let (constraint, subject) = match self.peek() {
            Some(b'v') => (PackMarker, Generic),
            Some(b'c') => (BaseClass, Assoc),
            Some(b'C') => (BaseClass, Compound),
            Some(b'b') => (BaseClass, Generic),
            Some(b'B') => (BaseClass, Substitution),
            Some(b't') => (SameType, Assoc),
            Some(b'T') => (SameType, Compound),
            Some(b's') => (SameType, Generic),
            Some(b'S') => (SameType, Substitution),
            Some(b'm') => (Layout, Assoc),
            Some(b'M') => (Layout, Compound),
            Some(b'l') => (Layout, Generic),
            Some(b'L') => (Layout, Substitution),
            Some(b'p') => (Protocol, Assoc),
            Some(b'P') => (Protocol, Compound),
            Some(b'Q') => (Protocol, Substitution),
            Some(b'h') => (SameShape, Generic),
            Some(c) if c.is_ascii_alphabetic() && c != b'd' && c != b'z' => {
                return Err(format!("generic requirement R{} is not decoded", c as char));
            }
            _ => (Protocol, Generic),
        };
        if !(constraint == Protocol && subject == Generic) {
            self.pos += 1;
        }
        let subject = match subject {
            Generic => {
                let (depth, index) = self.generic_param_index()?;
                let param = self.number(K::GenericParam, index, depth)?;
                self.ty(param)?
            }
            Assoc | Compound => {
                let (depth, index) = self.generic_param_index()?;
                let param = self.number(K::GenericParam, index, depth)?;
                let base = self.ty(param)?;
                let ty = if subject == Assoc {
                    self.associated_simple(base)?
                } else {
                    self.associated_compound(Some(base))?
                };
                self.substitutions.push(ty.clone());
                ty
            }
            Substitution => self
                .pop_kind(K::Type)
                .ok_or("requirement without subject type")?,
        };
        match constraint {
            PackMarker => self.node(K::Requirement, Some("pack"), vec![subject]),
            Protocol => {
                let protocol = self.pop_protocol()?;
                self.node(K::Requirement, Some(": "), vec![subject, protocol])
            }
            BaseClass => {
                let class = self
                    .pop_kind(K::Type)
                    .ok_or("base class requirement without type")?;
                self.node(K::Requirement, Some(": "), vec![subject, class])
            }
            SameType => {
                let other = self
                    .pop_kind(K::Type)
                    .ok_or("same-type requirement without type")?;
                self.node(K::Requirement, Some(" == "), vec![subject, other])
            }
            SameShape => {
                let other = self
                    .pop_kind(K::Type)
                    .ok_or("same-shape requirement without type")?;
                self.node(K::Requirement, Some(".shape == "), vec![subject, other])
            }
            Layout => {
                let name = match self.next() {
                    Some(b'U') => "_UnknownLayout".to_owned(),
                    Some(b'R') => "_RefCountedObject".to_owned(),
                    Some(b'N') => "_NativeRefCountedObject".to_owned(),
                    Some(b'C') => "AnyObject".to_owned(),
                    Some(b'D') => "_NativeClass".to_owned(),
                    Some(b'T') => "_Trivial".to_owned(),
                    Some(b'B') => "_BridgeObject".to_owned(),
                    Some(c @ (b'E' | b'M')) => {
                        let size = self.index()?;
                        let alignment = self.index()?;
                        let base = if c == b'E' {
                            "_Trivial"
                        } else {
                            "_TrivialAtMost"
                        };
                        format!("{base}({size}, {alignment})")
                    }
                    Some(c @ (b'e' | b'm')) => {
                        let size = self.index()?;
                        let base = if c == b'e' {
                            "_Trivial"
                        } else {
                            "_TrivialAtMost"
                        };
                        format!("{base}({size})")
                    }
                    _ => return Err("unknown layout constraint".into()),
                };
                let layout = self.node(K::Identifier, Some(&name), vec![])?;
                self.node(K::Requirement, Some(": "), vec![subject, layout])
            }
        }
    }

    fn generic_signature_with(&mut self, counts: Vec<N>) -> R<N> {
        let mut requirements = Vec::new();
        while let Some(requirement) = self.pop_kind(K::Requirement) {
            requirements.push(requirement);
        }
        requirements.reverse();
        let mut children = counts;
        children.extend(requirements);
        self.node(K::GenericSignature, None, children)
    }

    /// `l`: one generic parameter at depth 0.
    fn generic_signature(&mut self) -> R<N> {
        let count = self.number(K::Number, 1, 0)?;
        self.generic_signature_with(vec![count])
    }

    /// `r` counts `l`: parameters per depth (`z` none, else an index + 1).
    fn generic_signature_with_counts(&mut self) -> R<N> {
        let mut counts = Vec::new();
        while !self.next_if(b'l') {
            if counts.len() >= 64 {
                return Err("too many generic parameter depths".into());
            }
            let count = if self.next_if(b'z') {
                0
            } else {
                self.index()?.checked_add(1).ok_or("overflow")?
            };
            let depth = counts.len() as u64;
            counts.push(self.number(K::Number, count, depth)?);
        }
        self.generic_signature_with(counts)
    }

    /// An associated type name: an identifier, optionally followed by
    /// (pushed after) the protocol that declares it.
    fn associated_name(&mut self) -> R<N> {
        if let Some(top) = self.stack.last()
            && top.kind == K::Type
        {
            if !top
                .children
                .first()
                .is_some_and(|c| matches!(c.kind, K::Protocol | K::SymbolicName))
            {
                return Err("associated type qualified by a non-protocol".into());
            }
            self.pop();
        }
        self.pop_kind(K::Identifier)
            .ok_or_else(|| "associated type without name".to_owned())
    }

    fn associated_simple(&mut self, base: N) -> R<N> {
        let name = self.associated_name()?;
        let member = self.node(K::DependentMemberType, None, vec![base, name])?;
        self.ty(member)
    }

    /// Names down to a first-element marker, applied outermost first.
    fn associated_compound(&mut self, base: Option<N>) -> R<N> {
        let mut names = Vec::new();
        loop {
            let first = self.pop_kind(K::FirstElementMarker).is_some();
            names.push(self.associated_name()?);
            if first {
                break;
            }
            if names.len() > 64 || self.stack.is_empty() {
                return Err("associated type path without first element marker".into());
            }
        }
        let mut base = match base {
            Some(base) => base,
            None => self
                .pop_kind(K::Type)
                .ok_or("associated type path without base")?,
        };
        while let Some(name) = names.pop() {
            let member = self.node(K::DependentMemberType, None, vec![base, name])?;
            base = self.ty(member)?;
        }
        Ok(base)
    }

    /// `Q`: dependent member types (associated types of generic parameters).
    fn archetype(&mut self) -> R<N> {
        let c = self.next().ok_or("unterminated Q")?;
        let ty = match c {
            b'a' => {
                let name = self.pop_kind(K::Identifier).ok_or("Qa without name")?;
                let base = self.pop_kind(K::Type).ok_or("Qa without base")?;
                let member = self.node(K::DependentMemberType, None, vec![base, name])?;
                self.ty(member)?
            }
            b'x' => {
                let name = self.associated_name()?;
                let base = self.pop_kind(K::Type).ok_or("Qx without base")?;
                let member = self.node(K::DependentMemberType, None, vec![base, name])?;
                self.ty(member)?
            }
            b'X' => self.associated_compound(None)?,
            b'y' | b'Y' | b'z' | b'Z' => {
                let (depth, index) = if matches!(c, b'y' | b'Y') {
                    self.generic_param_index()?
                } else {
                    (0, 0)
                };
                let param = self.number(K::GenericParam, index, depth)?;
                let base = self.ty(param)?;
                if matches!(c, b'y' | b'z') {
                    self.associated_simple(base)?
                } else {
                    self.associated_compound(Some(base))?
                }
            }
            other => return Err(format!("archetype Q{} is not decoded", other as char)),
        };
        self.substitutions.push(ty.clone());
        Ok(ty)
    }

    /// `o` + fixity: the preceding identifier spells an operator with
    /// one lowercase letter per operator character.
    fn operator_identifier(&mut self) -> R<N> {
        const TABLE: &[u8; 26] = b"& @/= >    <*!|+?%-~   ^ .";
        let fixity = match self.next() {
            Some(b'i') => "infix",
            Some(b'p') => "prefix",
            Some(b'P') => "postfix",
            _ => return Err("unknown operator fixity".into()),
        };
        let ident = self
            .pop_kind(K::Identifier)
            .ok_or("operator without name")?;
        let mut name = String::new();
        for c in ident.text.as_deref().unwrap_or("").chars() {
            if !c.is_ascii() {
                name.push(c);
                continue;
            }
            let mapped = c
                .is_ascii_lowercase()
                .then(|| TABLE[(c as u8 - b'a') as usize])
                .filter(|m| *m != b' ')
                .ok_or("invalid operator character")?;
            name.push(mapped as char);
        }
        self.node(K::Identifier, Some(&format!("{name} {fixity}")), vec![])
    }

    /// `w` + two letters: a value witness function of a type.
    fn value_witness(&mut self) -> R<N> {
        let code = [
            self.next().ok_or("unterminated w")?,
            self.next().ok_or("unterminated w")?,
        ];
        let name = match &code {
            b"al" => "allocateBuffer",
            b"ca" => "assignWithCopy",
            b"ta" => "assignWithTake",
            b"de" => "deallocateBuffer",
            b"xx" => "destroy",
            b"XX" => "destroyBuffer",
            b"Xx" => "destroyArray",
            b"CP" => "initializeBufferWithCopyOfBuffer",
            b"Cp" => "initializeBufferWithCopy",
            b"cp" => "initializeWithCopy",
            b"Tk" => "initializeBufferWithTake",
            b"tk" => "initializeWithTake",
            b"pr" => "projectBuffer",
            b"TK" => "initializeBufferWithTakeOfBuffer",
            b"Cc" => "initializeArrayWithCopy",
            b"Tt" => "initializeArrayWithTakeFrontToBack",
            b"tT" => "initializeArrayWithTakeBackToFront",
            b"xs" => "storeExtraInhabitant",
            b"xg" => "getExtraInhabitantIndex",
            b"ug" => "getEnumTag",
            b"up" => "destructiveProjectEnumData",
            b"ui" => "destructiveInjectEnumTag",
            b"et" => "getEnumTagSinglePayload",
            b"st" => "storeEnumTagSinglePayload",
            _ => return Err("unknown value witness kind".into()),
        };
        let ty = self.pop_kind(K::Type).ok_or("value witness without type")?;
        self.wrapper(&format!("{name} value witness for "), ty)
    }

    /// Labels after a function's name: `y` for none, else one identifier
    /// or `_` per parameter.
    fn param_labels(&mut self, ty: &N) -> R<Option<N>> {
        if self.pop_kind(K::EmptyList).is_some() {
            return Ok(Some(self.node(K::LabelList, None, vec![])?));
        }
        let mut function = ty.children.first().ok_or("empty type")?.clone();
        if function.kind == K::DependentGenericType {
            function = function.children[1].children[0].clone();
        }
        if !matches!(function.kind, K::FunctionType | K::NoEscapeFunctionType) {
            return Ok(None);
        }
        let params = &function.children[0].children[0].children[0];
        let count = if params.kind == K::Tuple {
            params.children.len()
        } else {
            1
        };
        if count == 0 {
            return Ok(None);
        }
        let mut labels = Vec::new();
        let mut any = false;
        for _ in 0..count {
            let label = self
                .pop_if(|node| matches!(node.kind, K::Identifier | K::FirstElementMarker))
                .ok_or("missing parameter label")?;
            any |= label.kind == K::Identifier;
            labels.push(label);
        }
        if !any {
            return Ok(Some(self.node(K::LabelList, None, vec![])?));
        }
        labels.reverse();
        Ok(Some(self.node(K::LabelList, None, labels)?))
    }

    fn plain_function(&mut self) -> R<N> {
        let signature = self.pop_kind(K::GenericSignature);
        let mut ty = self.function_type(K::FunctionType)?;
        let labels = self.param_labels(&ty)?;
        if let Some(signature) = signature {
            let dependent = self.node(K::DependentGenericType, None, vec![signature, ty])?;
            ty = self.ty(dependent)?;
        }
        let name = self.pop_if(is_decl_name).ok_or("function without name")?;
        let context = self.pop_context()?;
        let mut children = vec![context, name, ty];
        children.extend(labels);
        self.node(K::Function, None, children)
    }

    fn entity(&mut self, kind: K) -> R<N> {
        let ty = self.pop_kind(K::Type).ok_or("entity without type")?;
        let labels = self.param_labels(&ty)?;
        let name = self.pop_if(is_decl_name).ok_or("entity without name")?;
        let context = self.pop_context()?;
        let mut children = vec![context, name, ty];
        children.extend(labels);
        self.node(kind, None, children)
    }

    fn subscript(&mut self) -> R<N> {
        let ty = self.pop_kind(K::Type).ok_or("subscript without type")?;
        let labels = self.param_labels(&ty)?;
        let context = self.pop_context()?;
        let name = self.node(K::Identifier, Some("subscript"), vec![])?;
        let mut children = vec![context, name, ty];
        children.extend(labels);
        let subscript = self.node(K::Subscript, None, children)?;
        self.accessor(subscript)
    }

    fn accessor(&mut self, child: N) -> R<N> {
        let name = match self.next() {
            Some(b'g') => "getter",
            Some(b's') => "setter",
            Some(b'm') => "materializeForSet",
            Some(b'G') => "getter",
            Some(b'w') => "willset",
            Some(b'W') => "didset",
            Some(b'r') => "read",
            Some(b'M') => "modify",
            Some(b'i') => "init",
            Some(b'p') => return Ok(child),
            Some(b'a') => match self.next() {
                Some(b'u') => "unsafeMutableAddressor",
                Some(b'O') => "owningMutableAddressor",
                Some(b'o') => "nativeOwningMutableAddressor",
                _ => return Err("unknown addressor".into()),
            },
            Some(b'l') => match self.next() {
                Some(b'u') => "unsafeAddressor",
                Some(b'O') => "owningAddressor",
                Some(b'o') => "nativeOwningAddressor",
                _ => return Err("unknown addressor".into()),
            },
            _ => return Err("unknown accessor".into()),
        };
        self.node(K::Accessor, Some(name), vec![child])
    }

    fn function_entity(&mut self) -> R<N> {
        let c = self.next().ok_or("unterminated f")?;
        let (kind, args) = match c {
            b'D' => (K::Deallocator, 0),
            b'd' => (K::Destructor, 0),
            b'E' => (K::IVarDestroyer, 0),
            b'e' => (K::IVarInitializer, 0),
            b'C' => (K::Allocator, 1),
            b'c' => (K::Constructor, 1),
            b'U' => (K::ExplicitClosure, 2),
            b'u' => (K::ImplicitClosure, 2),
            b'A' => (K::DefaultArgument, 3),
            _ => return Err(format!("unknown function entity f{}", c as char)),
        };
        let mut extra = Vec::new();
        match args {
            1 => {
                let ty = self.pop_kind(K::Type).ok_or("initializer without type")?;
                let labels = self.param_labels(&ty)?;
                extra.push(ty);
                extra.extend(labels);
            }
            2 => {
                let index = self.index()?;
                let number = self.number(K::Number, index, 0)?;
                let ty = self.pop_kind(K::Type).ok_or("closure without type")?;
                extra.push(ty);
                extra.push(number);
            }
            3 => {
                let index = self.index()?;
                extra.push(self.number(K::Number, index, 0)?);
            }
            _ => {}
        }
        let context = self.pop_context()?;
        let mut children = vec![context];
        children.extend(extra);
        self.node(kind, None, children)
    }

    fn pop_conformance(&mut self) -> R<N> {
        let module = self.pop_module().ok_or("conformance without module")?;
        let protocol = self.pop_protocol()?;
        let ty = self.pop_kind(K::Type).ok_or("conformance without type")?;
        self.node(K::Conformance, None, vec![ty, protocol, module])
    }

    fn wrapper(&mut self, text: &str, child: N) -> R<N> {
        self.node(K::Wrapper, Some(text), vec![child])
    }

    fn metadata(&mut self) -> R<N> {
        let c = self.next().ok_or("unterminated M")?;
        let text = match c {
            b'a' => "type metadata accessor for ",
            b'n' => "nominal type descriptor for ",
            b'm' => "metaclass for ",
            b'f' => "full type metadata for ",
            // `MN` is the noncanonical specialized metadata (Demangler.cpp
            // `NoncanonicalSpecializedGenericTypeMetadata`); plain type
            // metadata is the operator `N` alone.
            b'N' => "noncanonical specialized generic type metadata for ",
            b'o' => "class metadata base offset for ",
            b'L' => "lazy cache variable for type metadata for ",
            b'l' => "type metadata singleton initialization cache for ",
            b'u' => "method lookup function for ",
            b'U' => "ObjC metadata update function for ",
            b'i' => "type metadata instantiation function for ",
            b'I' => "type metadata instantiation cache for ",
            b'P' => "generic type metadata pattern for ",
            b'r' => "type metadata completion function for ",
            b'p' => {
                let protocol = self.pop_protocol()?;
                return self.wrapper("protocol descriptor for ", protocol);
            }
            b'c' => {
                let conformance = self.pop_conformance()?;
                return self.wrapper("protocol conformance descriptor for ", conformance);
            }
            b'V' => {
                let entity = self
                    .pop_if(is_entity)
                    .ok_or("property descriptor without entity")?;
                return self.wrapper("property descriptor for ", entity);
            }
            _ => return Err(format!("unknown metadata symbol M{}", c as char)),
        };
        let ty = self
            .pop_kind(K::Type)
            .ok_or("metadata symbol without type")?;
        self.wrapper(text, ty)
    }

    fn witness(&mut self) -> R<N> {
        let c = self.next().ok_or("unterminated W")?;
        match c {
            b'V' => {
                let ty = self
                    .pop_kind(K::Type)
                    .ok_or("value witness table without type")?;
                self.wrapper("value witness table for ", ty)
            }
            b'v' => {
                let text = match self.next() {
                    Some(b'd') => "direct field offset for ",
                    Some(b'i') => "indirect field offset for ",
                    _ => return Err("unknown field offset kind".into()),
                };
                let entity = self
                    .pop_if(is_entity)
                    .ok_or("field offset without entity")?;
                self.wrapper(text, entity)
            }
            b'P' | b'p' | b'a' | b'G' | b'I' => {
                let text = match c {
                    b'P' => "protocol witness table for ",
                    b'p' => "protocol witness table pattern for ",
                    b'a' => "protocol witness table accessor for ",
                    b'G' => "generic protocol witness table for ",
                    _ => "instantiation function for generic protocol witness table for ",
                };
                let conformance = self.pop_conformance()?;
                self.wrapper(text, conformance)
            }
            b'l' | b'L' => {
                let conformance = self.pop_conformance()?;
                let ty = self
                    .pop_kind(K::Type)
                    .ok_or("lazy witness table without type")?;
                let text = if c == b'l' {
                    "lazy protocol witness table accessor for type "
                } else {
                    "lazy protocol witness table cache variable for type "
                };
                let head = self.wrapper(text, ty)?;
                let tail = self.wrapper(" and conformance ", conformance)?;
                self.node(K::Wrapper, Some("\u{0}pair"), vec![head, tail])
            }
            _ => Err(format!("unknown witness symbol W{}", c as char)),
        }
    }

    fn thunk(&mut self) -> R<N> {
        let c = self.next().ok_or("unterminated T")?;
        match c {
            b'o' => self.node(K::Attribute, Some("@objc "), vec![]),
            b'O' => self.node(K::Attribute, Some("@nonobjc "), vec![]),
            b'D' => self.node(K::Attribute, Some("dynamic "), vec![]),
            b'd' => self.node(K::Attribute, Some("super "), vec![]),
            b'j' => self.node(K::Attribute, Some("dispatch thunk of "), vec![]),
            b'm' => self.node(K::Attribute, Some("merged "), vec![]),
            b'A' => self.node(K::Attribute, Some("partial apply forwarder for "), vec![]),
            b'a' => self.node(
                K::Attribute,
                Some("partial apply ObjC forwarder for "),
                vec![],
            ),
            b'q' => {
                let entity = self
                    .pop_if(is_entity)
                    .ok_or("method descriptor without entity")?;
                self.wrapper("method descriptor for ", entity)
            }
            b'W' => {
                let entity = self.pop_if(is_entity).ok_or("witness without entity")?;
                let conformance = self.pop_conformance()?;
                let witness = self.wrapper("protocol witness for ", entity)?;
                self.node(K::Wrapper, Some(""), vec![witness, conformance])
            }
            _ => Err(format!("thunk T{} is not decoded", c as char)),
        }
    }
}

/// `Sc` standard types (Swift's StandardTypesMangling.def), printed in module Swift.
fn concurrency_type(c: u8) -> Option<(K, &'static str)> {
    use K::{Class, Protocol, Structure};
    Some(match c {
        b'A' => (Protocol, "Actor"),
        b'C' => (Structure, "CheckedContinuation"),
        b'c' => (Structure, "UnsafeContinuation"),
        b'E' => (Structure, "CancellationError"),
        b'e' => (Structure, "UnownedSerialExecutor"),
        b'F' => (Protocol, "Executor"),
        b'f' => (Protocol, "SerialExecutor"),
        b'G' => (Structure, "TaskGroup"),
        b'g' => (Structure, "ThrowingTaskGroup"),
        b'h' => (Protocol, "TaskExecutor"),
        b'I' => (Protocol, "AsyncIteratorProtocol"),
        b'i' => (Protocol, "AsyncSequence"),
        b'J' => (Structure, "UnownedJob"),
        b'M' => (Class, "MainActor"),
        b'P' => (Structure, "TaskPriority"),
        b'S' => (Structure, "AsyncStream"),
        b's' => (Structure, "AsyncThrowingStream"),
        b'T' => (Structure, "Task"),
        b't' => (Structure, "UnsafeCurrentTask"),
        _ => return None,
    })
}

fn standard_type(c: u8) -> Option<(K, &'static str)> {
    use K::{Enum, Protocol, Structure};
    Some(match c {
        b'A' => (Structure, "AutoreleasingUnsafeMutablePointer"),
        b'a' => (Structure, "Array"),
        b'b' => (Structure, "Bool"),
        b'D' => (Structure, "Dictionary"),
        b'd' => (Structure, "Double"),
        b'f' => (Structure, "Float"),
        b'h' => (Structure, "Set"),
        b'I' => (Structure, "DefaultIndices"),
        b'i' => (Structure, "Int"),
        b'J' => (Structure, "Character"),
        b'N' => (Structure, "ClosedRange"),
        b'n' => (Structure, "Range"),
        b'O' => (Structure, "ObjectIdentifier"),
        b'P' => (Structure, "UnsafePointer"),
        b'p' => (Structure, "UnsafeMutablePointer"),
        b'R' => (Structure, "UnsafeBufferPointer"),
        b'r' => (Structure, "UnsafeMutableBufferPointer"),
        b'S' => (Structure, "String"),
        b's' => (Structure, "Substring"),
        b'u' => (Structure, "UInt"),
        b'V' => (Structure, "UnsafeRawPointer"),
        b'v' => (Structure, "UnsafeMutableRawPointer"),
        b'W' => (Structure, "UnsafeRawBufferPointer"),
        b'w' => (Structure, "UnsafeMutableRawBufferPointer"),
        b'q' => (Enum, "Optional"),
        b'B' => (Protocol, "BinaryFloatingPoint"),
        b'E' => (Protocol, "Encodable"),
        b'e' => (Protocol, "Decodable"),
        b'F' => (Protocol, "FloatingPoint"),
        b'G' => (Protocol, "RandomNumberGenerator"),
        b'H' => (Protocol, "Hashable"),
        b'j' => (Protocol, "Numeric"),
        b'K' => (Protocol, "BidirectionalCollection"),
        b'k' => (Protocol, "RandomAccessCollection"),
        b'L' => (Protocol, "Comparable"),
        b'l' => (Protocol, "Collection"),
        b'M' => (Protocol, "MutableCollection"),
        b'm' => (Protocol, "RangeReplaceableCollection"),
        b'Q' => (Protocol, "Equatable"),
        b'T' => (Protocol, "Sequence"),
        b't' => (Protocol, "IteratorProtocol"),
        b'U' => (Protocol, "UnsignedInteger"),
        b'X' => (Protocol, "RangeExpression"),
        b'x' => (Protocol, "Strideable"),
        b'Y' => (Protocol, "RawRepresentable"),
        b'y' => (Protocol, "StringProtocol"),
        b'Z' => (Protocol, "SignedInteger"),
        b'z' => (Protocol, "BinaryInteger"),
        _ => return None,
    })
}

/// The name of generic parameter `index` at `depth`: `A`, `B`, ... `Z`,
/// `BA`, ... and the depth appended when it is not 0.
fn generic_param_name(depth: u64, index: u64) -> String {
    let mut name = String::new();
    let mut index = index;
    loop {
        name.push((b'A' + (index % 26) as u8) as char);
        index /= 26;
        if index == 0 {
            break;
        }
    }
    if depth != 0 {
        name.push_str(&depth.to_string());
    }
    name
}

#[derive(Default)]
struct Printer {
    out: String,
}

impl Printer {
    fn text(&mut self, text: &str) {
        self.out.push_str(text);
    }

    fn node(&mut self, node: &N, depth: usize) -> R<()> {
        if depth > MAX_PRINT_DEPTH || self.out.len() > MAX_TEXT {
            return Err("demangled tree too deep".into());
        }
        let d = depth + 1;
        match node.kind {
            K::Module | K::Identifier | K::Builtin | K::SymbolicName => {
                self.text(node.text.as_deref().unwrap_or(""))
            }
            K::Type => self.node(&node.children[0], d)?,
            K::Class | K::Structure | K::Enum | K::Protocol | K::TypeAlias => {
                self.context(&node.children[0], d)?;
                self.node(&node.children[1], d)?;
            }
            K::PrivateDeclName => {
                self.text("(");
                self.node(&node.children[0], d)?;
                self.text(" in ");
                self.node(&node.children[1], d)?;
                self.text(")");
            }
            K::LocalDeclName => {
                self.text("(");
                self.node(&node.children[0], d)?;
                self.text(&format!(" #{})", node.children[1].index + 1));
            }
            K::Extension => {
                self.text("(extension in ");
                self.node(&node.children[0], d)?;
                self.text("):");
                self.node(&node.children[1], d)?;
            }
            K::BoundGeneric => {
                self.node(&node.children[0], d)?;
                self.text("<");
                self.list(&node.children[1].children, ", ", d)?;
                self.text(">");
            }
            K::TypeList => self.list(&node.children, ", ", d)?,
            K::Tuple => {
                self.text("(");
                self.list(&node.children, ", ", d)?;
                self.text(")");
            }
            K::TupleElement => {
                if node.text.as_deref() == Some("...") {
                    self.node(&node.children[0], d)?;
                    self.text("...");
                } else {
                    if let Some(label) = node.children.get(1) {
                        self.node(label, d)?;
                        self.text(": ");
                    }
                    self.node(&node.children[0], d)?;
                }
            }
            K::FunctionType | K::NoEscapeFunctionType | K::ObjCBlock | K::CFunctionPointer => {
                match node.kind {
                    K::ObjCBlock => self.text("@convention(block) "),
                    K::CFunctionPointer => self.text("@convention(c) "),
                    _ => {}
                }
                self.function_signature(node, None, d)?;
            }
            K::InOut => {
                self.text("inout ");
                self.node(&node.children[0], d)?;
            }
            K::Owned => {
                self.text("__owned ");
                self.node(&node.children[0], d)?;
            }
            K::Shared => {
                self.text("__shared ");
                self.node(&node.children[0], d)?;
            }
            K::Metatype | K::ExistentialMetatype => {
                self.node(&node.children[0], d)?;
                self.text(".Type");
            }
            K::ProtocolList => {
                if node.children.is_empty() {
                    self.text("Any");
                } else {
                    self.list(&node.children, " & ", d)?;
                }
            }
            K::ProtocolListWithAnyObject => {
                let list = &node.children[0];
                if !list.children.is_empty() {
                    self.list(&list.children, " & ", d)?;
                    self.text(" & ");
                }
                self.text("AnyObject");
            }
            K::GenericParam => self.text(&generic_param_name(node.depth, node.index)),
            K::DependentMemberType => {
                self.node(&node.children[0], d)?;
                self.text(".");
                self.node(&node.children[1], d)?;
            }
            K::DependentGenericType => {
                self.generic_signature(&node.children[0], d)?;
                self.text(" ");
                self.node(&node.children[1], d)?;
            }
            K::GenericSignature => self.generic_signature(node, d)?,
            K::Function | K::Variable | K::Subscript => self.entity(node, None, d)?,
            K::Accessor => {
                let child = &node.children[0];
                self.entity(child, node.text.as_deref(), d)?;
            }
            K::Static => {
                self.text("static ");
                self.node(&node.children[0], d)?;
            }
            K::Allocator | K::Constructor => {
                self.context(&node.children[0], d)?;
                self.text(if node.kind == K::Allocator {
                    "__allocating_init"
                } else {
                    "init"
                });
                let ty = &node.children[1];
                self.typed_signature(ty, node.children.get(2), d)?;
            }
            K::Deallocator | K::Destructor | K::IVarInitializer | K::IVarDestroyer => {
                self.context(&node.children[0], d)?;
                self.text(match node.kind {
                    K::Deallocator => "__deallocating_deinit",
                    K::Destructor => "deinit",
                    K::IVarInitializer => "__ivar_initializer",
                    _ => "__ivar_destroyer",
                });
            }
            K::ExplicitClosure | K::ImplicitClosure => {
                let number = node.children[2].index + 1;
                self.text(if node.kind == K::ExplicitClosure {
                    "closure #"
                } else {
                    "implicit closure #"
                });
                self.text(&number.to_string());
                self.text(" ");
                self.node(&node.children[1], d)?;
                self.text(" in ");
                self.node(&node.children[0], d)?;
            }
            K::DefaultArgument => {
                self.text(&format!("default argument {} of ", node.children[1].index));
                self.node(&node.children[0], d)?;
            }
            K::Conformance => {
                self.node(&node.children[0], d)?;
                self.text(" : ");
                self.node(&node.children[1], d)?;
                self.text(" in ");
                self.node(&node.children[2], d)?;
            }
            K::Wrapper => {
                if node.text.as_deref() == Some("\u{0}pair") {
                    self.node(&node.children[0], d)?;
                    self.node(&node.children[1], d)?;
                } else if node.text.as_deref() == Some("") {
                    // A protocol witness: entity, then its conformance.
                    self.node(&node.children[0], d)?;
                    self.text(" in conformance ");
                    self.node(&node.children[1], d)?;
                } else {
                    self.text(node.text.as_deref().unwrap_or(""));
                    self.node(&node.children[0], d)?;
                }
            }
            K::Number => self.text(&node.index.to_string()),
            other => return Err(format!("cannot print {other:?}")),
        }
        Ok(())
    }

    fn list(&mut self, nodes: &[N], separator: &str, depth: usize) -> R<()> {
        for (index, node) in nodes.iter().enumerate() {
            if index > 0 {
                self.text(separator);
            }
            self.node(node, depth)?;
        }
        Ok(())
    }

    /// A context followed by `.`, except a closure or accessor context,
    /// which reads as `... in context`.
    fn context(&mut self, context: &N, depth: usize) -> R<()> {
        self.node(context, depth)?;
        self.text(".");
        Ok(())
    }

    fn generic_signature(&mut self, signature: &N, depth: usize) -> R<()> {
        self.text("<");
        let mut first = true;
        for count in signature.children.iter().filter(|c| c.kind == K::Number) {
            for index in 0..count.index.min(1024) {
                if !first {
                    self.text(", ");
                }
                first = false;
                self.text(&generic_param_name(count.depth, index));
            }
        }
        let requirements: Vec<&N> = signature
            .children
            .iter()
            .filter(|c| c.kind == K::Requirement && c.text.as_deref() != Some("pack"))
            .collect();
        if !requirements.is_empty() {
            self.text(" where ");
            for (index, requirement) in requirements.iter().enumerate() {
                if index > 0 {
                    self.text(", ");
                }
                self.node(&requirement.children[0], depth)?;
                self.text(requirement.text.as_deref().unwrap_or(": "));
                self.node(&requirement.children[1], depth)?;
            }
        }
        self.text(">");
        Ok(())
    }

    /// `(labels: params) async throws -> result`.
    fn function_signature(&mut self, function: &N, labels: Option<&N>, depth: usize) -> R<()> {
        let params = &function.children[0].children[0].children[0];
        self.text("(");
        let elements: Vec<N> = if params.kind == K::Tuple {
            params.children.clone()
        } else {
            vec![function.children[0].children[0].clone()]
        };
        let label_list = labels.map(|labels| &labels.children);
        for (index, element) in elements.iter().enumerate() {
            if index > 0 {
                self.text(", ");
            }
            if let Some(labels) = label_list
                && !labels.is_empty()
            {
                match labels.get(index) {
                    Some(label) if label.kind == K::Identifier => {
                        self.node(label, depth)?;
                        self.text(": ");
                    }
                    _ => self.text("_: "),
                }
            }
            self.node(element, depth)?;
        }
        self.text(")");
        for flag in &function.children[2..] {
            match flag.kind {
                K::Async => self.text(" async"),
                K::Throws => self.text(" throws"),
                _ => {}
            }
        }
        self.text(" -> ");
        self.node(&function.children[1].children[0], depth)?;
        Ok(())
    }

    /// The signature of an entity whose type is `ty`: a function's
    /// parameter list and result, or ` : type`.
    fn typed_signature(&mut self, ty: &N, labels: Option<&N>, depth: usize) -> R<()> {
        let mut inner = &ty.children[0];
        if inner.kind == K::DependentGenericType {
            self.generic_signature(&inner.children[0], depth)?;
            inner = &inner.children[1].children[0];
        }
        if matches!(inner.kind, K::FunctionType | K::NoEscapeFunctionType) {
            self.function_signature(inner, labels, depth)
        } else {
            self.text(" : ");
            self.node(ty, depth)
        }
    }

    fn entity(&mut self, node: &N, accessor: Option<&str>, depth: usize) -> R<()> {
        self.context(&node.children[0], depth)?;
        self.node(&node.children[1], depth)?;
        let ty = &node.children[2];
        let labels = node.children.get(3);
        if let Some(accessor) = accessor {
            self.text(".");
            self.text(accessor);
            self.text(" : ");
            return self.node(ty, depth);
        }
        if node.kind == K::Variable {
            self.text(" : ");
            return self.node(ty, depth);
        }
        self.typed_signature(ty, labels, depth)
    }
}

#[cfg(test)]
mod tests_support {
    use std::cell::Cell;

    thread_local! {
        /// Stack pushes made on this thread, for the repeat-expansion test.
        pub(super) static PUSHES: Cell<u64> = const { Cell::new(0) };
    }
}

#[cfg(test)]
mod bound_tests {
    use super::*;

    fn nested_structs(levels: usize) -> String {
        let mut name = String::from("$s1a1bV");
        for _ in 0..levels {
            name.push_str("1cV");
        }
        name
    }

    /// P2-L11b: a repeated substitution is charged against the node cap
    /// before it is pushed, not after hundreds of thousands of pushes.
    #[test]
    fn substitution_repeats_are_charged_before_pushing() {
        let mut name = String::from("$s1aA");
        for _ in 0..50 {
            name.push_str("2048a");
        }
        tests_support::PUSHES.with(|pushes| pushes.set(0));
        let outcome = demangle(&name);
        let pushes = tests_support::PUSHES.with(|pushes| pushes.get());
        assert!(
            matches!(&outcome, Demangled::Partial { reason, .. } if reason.contains("node limit")),
            "{outcome:?}"
        );
        // Repeats plus the few parsed nodes; uncharged, 50 x 2048 were pushed.
        assert!(pushes <= MAX_NODES as u64 + 16, "{pushes} pushes");
    }

    /// P1-L2: deep nesting is refused at MAX_NODE_HEIGHT while parsing, so
    /// bind_nested, printing and dropping stay shallow. Run on a thread
    /// with a small stack; the input is safe only with the cap in place.
    #[test]
    fn deep_nesting_is_refused_on_a_small_stack() {
        let outcome = std::thread::Builder::new()
            .stack_size(256 * 1024)
            .spawn(|| {
                let deep = demangle(&nested_structs(1_300));
                let shallow = demangle(&nested_structs(3));
                (deep, shallow)
            })
            .unwrap()
            .join()
            .unwrap();
        assert!(
            matches!(&outcome.0, Demangled::Partial { reason, .. } if reason.contains("nests too deeply")),
            "{:?}",
            outcome.0
        );
        assert!(matches!(outcome.1, Demangled::Full(_)), "{:?}", outcome.1);
    }
}
