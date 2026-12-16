//! Function prototypes: a built-in libc/Win32 table plus the `proto:`
//! comment override parsed by [`parse_proto`].
//!
//! The `type-hint:` comments describe struct layouts and are not used by
//! the decompiler.

use serde::{Deserialize, Serialize};

use crate::engine::decompile::abi::CallConv;
use crate::engine::decompile::types::CType;

/// Comment prefix carrying a function prototype override.
pub const PROTO_PREFIX: &str = "proto:";

/// Parameter and return types of one function.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Proto {
    /// Return type.
    pub ret: CType,
    /// Parameter types, in order.
    pub params: Vec<CType>,
    /// Whether the parameter list ends in `...`.
    pub variadic: bool,
}

/// Strip import/PLT/stdcall decoration from a symbol name.
pub fn normalize(name: &str) -> &str {
    let name = name.strip_prefix("__imp_").unwrap_or(name);
    let name = name.strip_prefix('_').unwrap_or(name);
    let name = name.strip_suffix("@plt").unwrap_or(name);
    match name.rfind('@') {
        Some(at) if at + 1 < name.len() && name[at + 1..].bytes().all(|b| b.is_ascii_digit()) => {
            &name[..at]
        }
        _ => name,
    }
}

fn int(bits: u16, signed: bool) -> CType {
    CType::Int {
        bits,
        signed: Some(signed),
    }
}

fn ptr(inner: CType) -> CType {
    CType::Ptr(Box::new(inner))
}

/// Built-in prototype by symbol name after normalisation.
pub fn builtin(name: &str, conv: CallConv) -> Option<Proto> {
    let name = normalize(name);
    let size_t = int(
        if matches!(conv, CallConv::Cdecl32 | CallConv::Stdcall32 { .. }) {
            32
        } else {
            64
        },
        false,
    );
    let long_bits = if matches!(
        conv,
        CallConv::Win64 | CallConv::Cdecl32 | CallConv::Stdcall32 { .. }
    ) {
        32
    } else {
        64
    };
    let c_int = int(32, true);
    let dword = int(32, false);
    let char_ptr = || ptr(int(8, true));
    let void_ptr = || ptr(CType::Void);
    let make = |ret: CType, params: Vec<CType>, variadic: bool| {
        Some(Proto {
            ret,
            params,
            variadic,
        })
    };
    match name {
        "strlen" => make(size_t, vec![char_ptr()], false),
        "strcmp" => make(c_int, vec![char_ptr(), char_ptr()], false),
        "strncmp" => make(c_int, vec![char_ptr(), char_ptr(), size_t], false),
        "strcpy" | "strcat" => make(char_ptr(), vec![char_ptr(), char_ptr()], false),
        "strncpy" => make(char_ptr(), vec![char_ptr(), char_ptr(), size_t], false),
        "strchr" | "strrchr" => make(char_ptr(), vec![char_ptr(), c_int], false),
        "strstr" => make(char_ptr(), vec![char_ptr(), char_ptr()], false),
        "memcpy" | "memmove" => make(void_ptr(), vec![void_ptr(), void_ptr(), size_t], false),
        "memset" => make(void_ptr(), vec![void_ptr(), c_int, size_t], false),
        "memcmp" => make(c_int, vec![void_ptr(), void_ptr(), size_t], false),
        "malloc" => make(void_ptr(), vec![size_t], false),
        "calloc" => make(void_ptr(), vec![size_t.clone(), size_t], false),
        "realloc" => make(void_ptr(), vec![void_ptr(), size_t], false),
        "free" => make(CType::Void, vec![void_ptr()], false),
        "printf" => make(c_int, vec![char_ptr()], true),
        "fprintf" => make(c_int, vec![void_ptr(), char_ptr()], true),
        "sprintf" => make(c_int, vec![char_ptr(), char_ptr()], true),
        "snprintf" => make(c_int, vec![char_ptr(), size_t, char_ptr()], true),
        "puts" => make(c_int, vec![char_ptr()], false),
        "fputs" => make(c_int, vec![char_ptr(), void_ptr()], false),
        "fopen" => make(void_ptr(), vec![char_ptr(), char_ptr()], false),
        "fclose" => make(c_int, vec![void_ptr()], false),
        "fread" | "fwrite" => make(
            size_t.clone(),
            vec![void_ptr(), size_t.clone(), size_t.clone(), void_ptr()],
            false,
        ),
        "fgets" => make(char_ptr(), vec![char_ptr(), c_int, void_ptr()], false),
        "exit" => make(CType::Void, vec![c_int], false),
        "abort" => make(CType::Void, vec![], false),
        "atoi" => make(c_int, vec![char_ptr()], false),
        "strtol" => make(
            int(long_bits, true),
            vec![char_ptr(), void_ptr(), c_int],
            false,
        ),
        "strtoul" => make(
            int(long_bits, false),
            vec![char_ptr(), void_ptr(), c_int],
            false,
        ),
        "getenv" => make(char_ptr(), vec![char_ptr()], false),
        "open" => make(c_int.clone(), vec![char_ptr(), c_int], true),
        "close" => make(c_int.clone(), vec![c_int], false),
        "read" | "write" => make(int(long_bits, true), vec![c_int, void_ptr(), size_t], false),
        "GetProcAddress" => make(void_ptr(), vec![void_ptr(), char_ptr()], false),
        "LoadLibraryA" | "LoadLibraryW" => make(void_ptr(), vec![char_ptr()], false),
        "GetModuleHandleA" | "GetModuleHandleW" => make(void_ptr(), vec![char_ptr()], false),
        "VirtualAlloc" => make(
            void_ptr(),
            vec![void_ptr(), size_t, dword.clone(), dword],
            false,
        ),
        "VirtualFree" => make(c_int, vec![void_ptr(), size_t, dword], false),
        "VirtualProtect" => make(c_int, vec![void_ptr(), size_t, dword, void_ptr()], false),
        "CreateFileA" | "CreateFileW" => make(
            void_ptr(),
            vec![
                char_ptr(),
                dword.clone(),
                dword.clone(),
                void_ptr(),
                dword.clone(),
                dword,
                void_ptr(),
            ],
            false,
        ),
        "ReadFile" | "WriteFile" => make(
            c_int,
            vec![void_ptr(), void_ptr(), dword, void_ptr(), void_ptr()],
            false,
        ),
        "CloseHandle" => make(c_int, vec![void_ptr()], false),
        "ExitProcess" => make(CType::Void, vec![dword], false),
        "GetLastError" => make(dword, vec![], false),
        "Sleep" => make(CType::Void, vec![dword], false),
        "MessageBoxA" | "MessageBoxW" => make(
            c_int,
            vec![void_ptr(), char_ptr(), char_ptr(), dword],
            false,
        ),
        _ => None,
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Tok {
    Ident(String),
    Star,
    LParen,
    RParen,
    Comma,
    Semi,
    Ellipsis,
}

/// One token with its display text and column in the source text.
struct Token {
    tok: Tok,
    text: String,
    col: usize,
}

fn unexpected(text: &str, col: usize) -> String {
    format!("unexpected token '{text}' at {col}")
}

fn tokenize(text: &str) -> Result<Vec<Token>, String> {
    let bytes = text.as_bytes();
    let mut toks = Vec::new();
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        if b.is_ascii_whitespace() {
            i += 1;
        } else if b == b'.' {
            if bytes[i..].starts_with(b"...") {
                toks.push(Token {
                    tok: Tok::Ellipsis,
                    text: "...".to_owned(),
                    col: i,
                });
                i += 3;
            } else {
                return Err(unexpected(".", i));
            }
        } else if b.is_ascii_alphabetic() || b == b'_' {
            let start = i;
            while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                i += 1;
            }
            let word = &text[start..i];
            // `const` qualifies a type but carries no meaning here.
            if word != "const" {
                toks.push(Token {
                    tok: Tok::Ident(word.to_owned()),
                    text: word.to_owned(),
                    col: start,
                });
            }
        } else {
            let tok = match b {
                b'*' => Tok::Star,
                b'(' => Tok::LParen,
                b')' => Tok::RParen,
                b',' => Tok::Comma,
                b';' => Tok::Semi,
                _ => {
                    let ch = text[i..].chars().next().expect("non-empty input");
                    return Err(unexpected(&ch.to_string(), i));
                }
            };
            toks.push(Token {
                tok,
                text: (b as char).to_string(),
                col: i,
            });
            i += 1;
        }
    }
    Ok(toks)
}

struct Parser {
    toks: Vec<Token>,
    pos: usize,
    end_col: usize,
}

impl Parser {
    fn peek(&self) -> Option<&Token> {
        self.toks.get(self.pos)
    }

    fn peek_at(&self, ahead: usize) -> Option<&Token> {
        self.toks.get(self.pos + ahead)
    }

    fn bump(&mut self) -> Option<Token> {
        let tok = self.toks.get(self.pos).map(|t| Token {
            tok: t.tok.clone(),
            text: t.text.clone(),
            col: t.col,
        });
        if tok.is_some() {
            self.pos += 1;
        }
        tok
    }

    fn err_here(&self) -> String {
        match self.peek() {
            Some(tok) => unexpected(&tok.text, tok.col),
            None => unexpected("", self.end_col),
        }
    }

    fn expect(&mut self, tok: &Tok) -> Result<(), String> {
        if matches!(self.peek().map(|t| &t.tok), Some(found) if found == tok) {
            self.pos += 1;
            Ok(())
        } else {
            Err(self.err_here())
        }
    }

    fn base_type(word: &str) -> Option<CType> {
        Some(match word {
            "void" => CType::Void,
            "bool" => CType::Bool,
            "char" => int(8, true),
            "int" => int(32, true),
            "unsigned" => int(32, false),
            "size_t" => int(64, false),
            "int8_t" => int(8, true),
            "int16_t" => int(16, true),
            "int32_t" => int(32, true),
            "int64_t" => int(64, true),
            "uint8_t" => int(8, false),
            "uint16_t" => int(16, false),
            "uint32_t" => int(32, false),
            "uint64_t" => int(64, false),
            _ => return None,
        })
    }

    /// One type plus its optional trailing name, which is discarded.
    fn parse_type(&mut self) -> Result<CType, String> {
        let Some(head) = self.bump() else {
            return Err(self.err_here());
        };
        let Tok::Ident(word) = &head.tok else {
            return Err(unexpected(&head.text, head.col));
        };
        let mut ty = Self::base_type(word).ok_or_else(|| unexpected(&head.text, head.col))?;
        while matches!(self.peek().map(|t| &t.tok), Some(Tok::Star)) {
            self.pos += 1;
            ty = ptr(ty);
        }
        if matches!(self.peek().map(|t| &t.tok), Some(Tok::Ident(_))) {
            self.pos += 1;
        }
        Ok(ty)
    }
}

/// Parse the text after the `proto:` prefix.
///
/// Grammar: `type ident? '(' params? ')' ';'?`, where a parameter is a
/// type with an optional name and the list may end in `...`.
///
/// # Errors
/// `unexpected token '<t>' at <col>` for any token outside the grammar.
pub fn parse_proto(text: &str) -> Result<Proto, String> {
    let mut parser = Parser {
        toks: tokenize(text)?,
        pos: 0,
        end_col: text.len(),
    };
    let ret = parser.parse_type()?;
    parser.expect(&Tok::LParen)?;

    let mut params = Vec::new();
    let mut variadic = false;
    let lone_void = matches!(parser.peek().map(|t| &t.tok), Some(Tok::Ident(word)) if word == "void")
        && matches!(parser.peek_at(1).map(|t| &t.tok), Some(Tok::RParen));
    if lone_void {
        parser.pos += 1;
    } else if !matches!(parser.peek().map(|t| &t.tok), Some(Tok::RParen)) {
        loop {
            params.push(parser.parse_type()?);
            if matches!(parser.peek().map(|t| &t.tok), Some(Tok::Comma)) {
                parser.pos += 1;
                if matches!(parser.peek().map(|t| &t.tok), Some(Tok::Ellipsis)) {
                    parser.pos += 1;
                    variadic = true;
                    break;
                }
            } else {
                break;
            }
        }
    }
    parser.expect(&Tok::RParen)?;
    if matches!(parser.peek().map(|t| &t.tok), Some(Tok::Semi)) {
        parser.pos += 1;
    }
    if parser.peek().is_some() {
        return Err(parser.err_here());
    }
    Ok(Proto {
        ret,
        params,
        variadic,
    })
}
