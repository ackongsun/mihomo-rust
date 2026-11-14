#![warn(clippy::all)]

use super::{analyze, compile, optimize, vm, Expr, RegexOptions, SyntaxConfig};
use regex_automata::nfa::thompson::{pikevm, State};
use std::collections::HashSet;
use std::mem::size_of;
use std::sync::{Arc, Mutex};

const MAX_PATTERNS: usize = 64;
const MAX_PATTERN: usize = 4096;
const MAX_NODES: usize = 1024;
const MAX_DEPTH: usize = 32;
const MAX_CAPTURES: usize = 16;
const MAX_DELEGATES: usize = 16;
const MAX_COMPILED: usize = 4 * 1024 * 1024;
const MAX_CACHES: usize = 512 * 1024;
const MAX_SCRATCH: usize = 256 * 1024;
const MATCH_FUEL: usize = 1_000_000;

/// Fixed, redacted failures for the admitted DNS regexp2 profile.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    Unsupported,
    InvalidPattern,
    CompileLimit,
    BindLimit,
    InvalidInput,
    InvalidIndex,
    MatchLimit,
}
impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Unsupported => "unsupported DNS regular expression profile",
            Self::InvalidPattern => "invalid DNS regular expression",
            Self::CompileLimit => "DNS regular expression compile budget exceeded",
            Self::BindLimit => "DNS regular expression runtime budget exceeded",
            Self::InvalidInput => "invalid DNS regular expression input",
            Self::InvalidIndex => "invalid DNS regular expression index",
            Self::MatchLimit => "DNS regular expression match budget exceeded",
        })
    }
}
impl std::error::Error for Error {}

/// A query's shared local matching work allowance, including non-regex rules.
#[derive(Debug)]
pub struct QueryBudget {
    remaining: usize,
}
impl Default for QueryBudget {
    fn default() -> Self {
        Self {
            remaining: 4_000_000,
        }
    }
}
impl QueryBudget {
    /// Charge work before it is performed. Exhaustion permanently drains this budget.
    pub fn spend(&mut self, units: usize) -> Result<(), Error> {
        match self.remaining.checked_sub(units) {
            Some(left) => {
                self.remaining = left;
                Ok(())
            }
            None => {
                self.remaining = 0;
                Err(Error::MatchLimit)
            }
        }
    }
}

struct Code {
    programs: Vec<vm::Prog>,
    retained: usize,
    cache_bound: usize,
}

/// Immutable compiled code; no mutable cache or runtime resource is retained.
#[derive(Clone)]
pub struct CompiledRegexSet {
    code: Arc<Code>,
}
impl std::fmt::Debug for CompiledRegexSet {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CompiledRegexSet")
            .field("patterns", &self.code.programs.len())
            .field("retained_bytes", &self.code.retained)
            .finish()
    }
}
struct Runtime {
    scratch: vm::Scratch,
    caches: Vec<Vec<pikevm::Cache>>,
}
/// A bound matcher owns its mutable cache and scratch, shared only by its calls.
pub struct RegexSet {
    code: Arc<Code>,
    runtime: Option<Mutex<Runtime>>,
}
impl std::fmt::Debug for RegexSet {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RegexSet")
            .field("patterns", &self.code.programs.len())
            .finish()
    }
}

impl CompiledRegexSet {
    /// Compile the complete catalog without DNS/provider/runtime resources.
    pub fn compile(patterns: &[&str]) -> Result<Self, Error> {
        if patterns.len() > MAX_PATTERNS {
            return Err(Error::CompileLimit);
        }
        let mut programs = Vec::with_capacity(patterns.len());
        let mut retained = size_of::<Code>() + patterns.len() * size_of::<vm::Prog>();
        let mut cache_bound = 0usize;
        for &pattern in patterns {
            audit_source(pattern)?;
            let mut options = RegexOptions {
                syntaxc: SyntaxConfig::new()
                    .case_insensitive(true)
                    .unicode(false)
                    .utf8(false),
                delegate_size_limit: Some(64 * 1024),
                delegate_dfa_size_limit: Some(0),
                ..RegexOptions::default()
            };
            let mut tree = Expr::parse_tree_with_flags(pattern, options.compute_flags())
                .map_err(|_| Error::InvalidPattern)?;
            let mut nodes = 0;
            let mut captures = 0;
            let mut closed_captures = 0u32;
            adapt(
                &mut tree.expr,
                0,
                &mut nodes,
                &mut captures,
                &mut closed_captures,
            )?;
            // AST nodes already carry the original (including local -i) flags.
            // A global backend i flag would incorrectly re-enable scoped -i.
            options.syntaxc = options.syntaxc.case_insensitive(false);
            let fixup = optimize::optimize(&mut tree);
            let info = analyze::analyze(&tree, fixup).map_err(|e| match e {
                super::Error::RuntimeError(super::RuntimeError::ResourceLimit) => {
                    Error::CompileLimit
                }
                _ => Error::Unsupported,
            })?;
            let mut program = compile::compile_options(
                &info,
                analyze::can_compile_as_anchored(&tree.expr),
                options,
            )
            .map_err(|e| match e {
                super::Error::RuntimeError(super::RuntimeError::ResourceLimit) => {
                    Error::CompileLimit
                }
                _ => Error::Unsupported,
            })?;
            if program.body.len() > 8192 || program.n_saves > vm::MAX_SAVES {
                return Err(Error::CompileLimit);
            }
            let mut program_bytes = program.body.capacity() * size_of::<vm::Insn>();
            let mut cache_bytes = 0;
            let mut delegates = 0;
            for instruction in &mut program.body {
                match instruction {
                    vm::Insn::Lit(value) => program_bytes += value.capacity(),
                    vm::Insn::Delegate(delegate) => {
                        if delegates == MAX_DELEGATES {
                            return Err(Error::CompileLimit);
                        }
                        delegate.cache_index = delegates;
                        delegates += 1;
                        program_bytes += delegate.pattern.capacity()
                            + delegate.inner.get_nfa().memory_usage()
                            + 512;
                        cache_bytes += delegate_cache_bound(&delegate.inner)?;
                    }
                    _ => {}
                }
            }
            if program_bytes > 128 * 1024 || cache_bytes > 64 * 1024 {
                return Err(Error::CompileLimit);
            }
            retained = retained
                .checked_add(program_bytes)
                .ok_or(Error::CompileLimit)?;
            cache_bound = cache_bound
                .checked_add(cache_bytes)
                .ok_or(Error::CompileLimit)?;
            if retained > MAX_COMPILED || cache_bound > MAX_CACHES {
                return Err(Error::CompileLimit);
            }
            programs.push(program);
        }
        Ok(Self {
            code: Arc::new(Code {
                programs,
                retained,
                cache_bound,
            }),
        })
    }
    /// Retained immutable code allocation allowance, excluding bound runtime caches.
    pub fn retained_bytes(&self) -> usize {
        self.code.retained
    }
    /// Allocate one independent, bounded runtime scratch/cache context.
    pub fn bind(&self) -> Result<RegexSet, Error> {
        if self.code.programs.is_empty() {
            return Ok(RegexSet {
                code: Arc::clone(&self.code),
                runtime: None,
            });
        }
        let scratch = vm::Scratch::new();
        if scratch.memory_usage() > MAX_SCRATCH {
            return Err(Error::BindLimit);
        }
        let mut caches = Vec::with_capacity(self.code.programs.len());
        let mut measured = 0;
        for program in &self.code.programs {
            let count = program
                .body
                .iter()
                .filter(|i| matches!(i, vm::Insn::Delegate(_)))
                .count();
            let mut entries = Vec::with_capacity(count);
            for instruction in &program.body {
                if let vm::Insn::Delegate(delegate) = instruction {
                    let cache = delegate.inner.create_cache();
                    measured += cache.memory_usage() + size_of::<pikevm::Cache>();
                    entries.push(cache);
                }
            }
            caches.push(entries);
        }
        if measured > self.code.cache_bound || self.code.cache_bound > MAX_CACHES {
            return Err(Error::BindLimit);
        }
        Ok(RegexSet {
            code: Arc::clone(&self.code),
            runtime: Some(Mutex::new(Runtime { scratch, caches })),
        })
    }
}
impl RegexSet {
    /// Match one catalog entry against ASCII DNS presentation text, charging the shared query.
    pub fn is_match(
        &self,
        index: usize,
        input: &str,
        budget: &mut QueryBudget,
    ) -> Result<bool, Error> {
        if !input.is_ascii() || input.len() > 1024 || input.contains(['\n', '\r']) {
            return Err(Error::InvalidInput);
        }
        let program = self.code.programs.get(index).ok_or(Error::InvalidIndex)?;
        let fuel = budget.remaining.min(MATCH_FUEL);
        if fuel == 0 {
            return Err(Error::MatchLimit);
        }
        let mut runtime = self
            .runtime
            .as_ref()
            .ok_or(Error::InvalidIndex)?
            .lock()
            .map_err(|_| Error::MatchLimit)?;
        let Runtime { scratch, caches } = &mut *runtime;
        let (result, spent) = vm::run_bounded(program, input, scratch, &mut caches[index], fuel);
        budget.spend(spent)?;
        result.map_err(|_| Error::MatchLimit)
    }
}

// The pinned PikeVM has two sparse state sets (two usize arrays each),
// two dense slot tables, and an epsilon stack. Every closure visits an NFA
// state once. Four words/frame and doubled Vec capacity cover FollowEpsilon;
// count capture edges as well as union edges, since both can push frames.
fn delegate_cache_bound(regex: &pikevm::PikeVM) -> Result<usize, Error> {
    let nfa = regex.get_nfa();
    let states = nfa.states().len();
    let slots = nfa.group_info().slot_len();
    let edges: usize = nfa
        .states()
        .iter()
        .map(|state| match state {
            State::Union { alternates } => alternates.len(),
            State::BinaryUnion { .. } => 2,
            State::Capture { .. } => 1,
            _ => 0,
        })
        .sum();
    let bound = (states + 1)
        .checked_mul((slots + 2) * 4 * size_of::<usize>())
        .and_then(|n| n.checked_add((edges + 1).max(4) * 8 * size_of::<usize>()))
        .and_then(|n| n.checked_add(size_of::<pikevm::Cache>()))
        .ok_or(Error::CompileLimit)?;
    if bound > 64 * 1024 {
        return Err(Error::CompileLimit);
    }
    Ok(bound)
}

// Audit before upstream parsing: enormous numeric references otherwise grow a
// BitSet before an AST can be inspected. This scanner imposes only syntax and
// allocation boundaries; matching remains the upstream engine's job.
fn audit_source(pattern: &str) -> Result<(), Error> {
    if pattern.len() > MAX_PATTERN {
        return Err(Error::CompileLimit);
    }
    if !pattern.is_ascii() {
        return Err(Error::Unsupported);
    }
    let bytes = pattern.as_bytes();
    let mut i = 0;
    let mut depth = 0usize;
    let mut captures = 0;
    let mut class = false;
    let mut names = HashSet::new();
    let mut numbered_reference = false;
    while i < bytes.len() {
        let c = bytes[i];
        if c == b'\\' {
            i += 1;
            let escape = *bytes.get(i).ok_or(Error::InvalidPattern)?;
            match escape {
                b'1'..=b'9' if !class => {
                    let (_, end) = number(bytes, i, MAX_CAPTURES)?;
                    numbered_reference = true;
                    i = end;
                    continue;
                }
                b'0' => {
                    let mut value = 0u32;
                    let mut n = 0;
                    while n < 3 && bytes.get(i).is_some_and(|b| (b'0'..=b'7').contains(b)) {
                        value = value * 8 + u32::from(bytes[i] - b'0');
                        i += 1;
                        n += 1;
                    }
                    if value > 127 {
                        return Err(Error::Unsupported);
                    }
                    continue;
                }
                b'x' | b'u' => {
                    let count = if escape == b'x' { 2 } else { 4 };
                    let end = i + 1 + count;
                    let digits = bytes.get(i + 1..end).ok_or(Error::InvalidPattern)?;
                    if !digits.iter().all(u8::is_ascii_hexdigit) {
                        return Err(Error::Unsupported);
                    }
                    let value = u32::from_str_radix(std::str::from_utf8(digits).unwrap(), 16)
                        .map_err(|_| Error::InvalidPattern)?;
                    if value > 127 {
                        return Err(Error::Unsupported);
                    }
                    i = end;
                    continue;
                }
                b'k' if !class => {
                    let open = *bytes.get(i + 1).ok_or(Error::InvalidPattern)?;
                    let close = match open {
                        b'<' => b'>',
                        b'\'' => b'\'',
                        _ => return Err(Error::Unsupported),
                    };
                    i += 2;
                    let start = i;
                    while bytes.get(i).is_some_and(|b| *b != close) {
                        i += 1;
                    }
                    if bytes.get(i) != Some(&close) || i == start {
                        return Err(Error::InvalidPattern);
                    }
                    if !bytes[start..i]
                        .iter()
                        .all(|b| b.is_ascii_alphanumeric() || *b == b'_')
                    {
                        return Err(Error::Unsupported);
                    }
                    // The backend accepts numeric IDs through the named-ref
                    // syntax too, and inserts them into a BitSet while parsing.
                    // Bound them before that allocation, just like \1 IDs.
                    if bytes[start].is_ascii_digit() {
                        let (group, end) = number(bytes, start, MAX_CAPTURES)?;
                        if end != i || group == 0 {
                            return Err(Error::Unsupported);
                        }
                        numbered_reference = true;
                    }
                }
                b'd' | b'D' | b's' | b'S' | b'w' | b'W' | b'b' | b'n' | b'r' | b't' | b'f'
                | b'v' | b'a' | b'e' => {}
                b'B' | b'A' | b'z' | b'Z' | b'G' if !class => {}
                b if !b.is_ascii_alphanumeric() && b != b'_' => {}
                _ => return Err(Error::Unsupported),
            }
            i += 1;
            continue;
        }
        if class {
            if c == b'['
                || bytes
                    .get(i..i + 2)
                    .is_some_and(|s| [b"&&".as_slice(), b"~~", b"--"].contains(&s))
            {
                return Err(Error::Unsupported);
            }
            if c == b']' {
                class = false;
            }
            i += 1;
            continue;
        }
        match c {
            b'[' => {
                class = true;
            }
            b'(' => {
                depth += 1;
                if depth > MAX_DEPTH {
                    return Err(Error::CompileLimit);
                }
                if bytes.get(i + 1) != Some(&b'?') {
                    captures += 1;
                } else {
                    let tail = &bytes[i + 2..];
                    if tail.starts_with(b"<=")
                        || tail.starts_with(b"<!")
                        || matches!(tail.first(), Some(b'=' | b'!' | b':' | b'>'))
                    {
                    } else if tail.first() == Some(&b'<') || tail.first() == Some(&b'\'') {
                        let close = if tail[0] == b'<' { b'>' } else { b'\'' };
                        let start = i + 3;
                        let end = bytes[start..]
                            .iter()
                            .position(|b| *b == close)
                            .map(|n| n + start)
                            .ok_or(Error::InvalidPattern)?;
                        let name = &pattern[start..end];
                        if name.is_empty()
                            || name.as_bytes()[0].is_ascii_digit()
                            || !name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
                            || !names.insert(name.to_owned())
                        {
                            return Err(Error::Unsupported);
                        }
                        captures += 1;
                        i = end;
                    } else {
                        let mut end = i + 2;
                        while bytes
                            .get(end)
                            .is_some_and(|b| matches!(b, b'i' | b'm' | b's' | b'-'))
                        {
                            end += 1;
                        }
                        if end == i + 2 || !matches!(bytes.get(end), Some(b')' | b':')) {
                            return Err(Error::Unsupported);
                        }
                        i = end - 1;
                    }
                }
                if captures > MAX_CAPTURES {
                    return Err(Error::CompileLimit);
                }
            }
            b')' => {
                depth = depth.checked_sub(1).ok_or(Error::InvalidPattern)?;
            }
            b'{' if bytes.get(i + 1) == Some(&b',') => return Err(Error::Unsupported),
            b'{' if bytes.get(i + 1).is_some_and(u8::is_ascii_digit) => {
                let (_, mut end) = number(bytes, i + 1, 1024)?;
                if bytes.get(end) == Some(&b',') {
                    end += 1;
                    if bytes.get(end).is_some_and(u8::is_ascii_digit) {
                        (_, end) = number(bytes, end, 1024)?;
                    }
                }
                if bytes.get(end) == Some(&b'}') && bytes.get(end + 1) == Some(&b'+') {
                    return Err(Error::Unsupported);
                }
            }
            b'*' | b'+' | b'?' if bytes.get(i + 1) == Some(&b'+') => {
                return Err(Error::Unsupported);
            }
            _ => {}
        }
        i += 1;
    }
    if depth != 0 || class {
        return Err(Error::InvalidPattern);
    }
    if numbered_reference && !names.is_empty() {
        return Err(Error::Unsupported);
    }
    Ok(())
}
fn number(bytes: &[u8], mut i: usize, max: usize) -> Result<(usize, usize), Error> {
    let mut value = 0usize;
    while let Some(digit) = bytes.get(i).filter(|b| b.is_ascii_digit()) {
        value = value
            .checked_mul(10)
            .and_then(|n| n.checked_add(usize::from(*digit - b'0')))
            .ok_or(Error::CompileLimit)?;
        if value > max {
            return Err(Error::CompileLimit);
        }
        i += 1;
    }
    Ok((value, i))
}

fn adapt(
    expr: &mut Expr,
    depth: usize,
    nodes: &mut usize,
    captures: &mut usize,
    closed_captures: &mut u32,
) -> Result<usize, Error> {
    *nodes += 1;
    if *nodes > MAX_NODES || depth > MAX_DEPTH {
        return Err(Error::CompileLimit);
    }
    let weight = match expr {
        Expr::Literal { val, casei } => {
            if !val.is_ascii() {
                return Err(Error::Unsupported);
            }
            if *casei && val.len() == 1 && val.as_bytes()[0].is_ascii_alphabetic() {
                let ch = val.as_bytes()[0];
                *expr = Expr::Delegate {
                    inner: format!(
                        "[{}{}]",
                        char::from(ch.to_ascii_lowercase()),
                        char::from(ch.to_ascii_uppercase())
                    ),
                    size: 1,
                    casei: false,
                };
            } else {
                *casei = false;
            }
            1
        }
        Expr::Concat(children) | Expr::Alt(children) => {
            // Track textual closure across alternatives too. A closed group
            // need not participate on every runtime path; the VM handles that.
            let mut total = 1usize;
            for child in children {
                total = total
                    .checked_add(adapt(child, depth + 1, nodes, captures, closed_captures)?)
                    .ok_or(Error::CompileLimit)?;
            }
            total
        }
        Expr::Group(child) => {
            *captures += 1;
            if *captures > MAX_CAPTURES {
                return Err(Error::CompileLimit);
            }
            // Capture IDs follow source order, before optimizer group-0 fixup.
            // Nested groups may close before this group does.
            let group = *captures;
            let weight = adapt(child, depth + 1, nodes, captures, closed_captures)?;
            *closed_captures |= 1u32 << group;
            weight
        }
        Expr::LookAround(child, _) | Expr::AtomicGroup(child) => {
            adapt(child, depth + 1, nodes, captures, closed_captures)?
        }
        Expr::Repeat { child, lo, hi, .. } => {
            if *lo > 1024 || (*hi != usize::MAX && *hi > 1024) {
                return Err(Error::CompileLimit);
            }
            let count = if *hi == usize::MAX { (*lo).max(1) } else { *hi };
            adapt(child, depth + 1, nodes, captures, closed_captures)?
                .checked_mul(count.max(1))
                .ok_or(Error::CompileLimit)?
        }
        Expr::Backref { group, .. } => {
            if *group == 0 || *group > MAX_CAPTURES || *closed_captures & (1u32 << *group) == 0 {
                return Err(Error::Unsupported);
            }
            1
        }
        Expr::Empty
        | Expr::Any { .. }
        | Expr::Assertion(_)
        | Expr::Delegate { .. }
        | Expr::ContinueFromPreviousMatchEnd => 1,
        _ => return Err(Error::Unsupported),
    };
    if weight > 4096 {
        return Err(Error::CompileLimit);
    }
    Ok(weight)
}

#[cfg(test)]
#[path = "tests.rs"]
mod tests;
