//! Audit the parsed AST before compiling. Perl classes and word assertions
//! are translated to Go's ASCII definitions; dot and literals remain Unicode.
//! Unicode property classes, octal/quoted escapes and Rust-only syntax are
//! outside this deliberately explicit common subset.
use super::*;
use regex_automata::{
    nfa::thompson::{self, pikevm, State, WhichCaptures},
    Input,
};
use regex_syntax::ast::{self, Ast};
use std::sync::Mutex;

pub(super) struct BoundedRegex {
    regex: pikevm::PikeVM,
    // One explicit PikeVM cache, whose NFA-derived maximum size is checked
    // before allocation; concurrent callers share it without a cache pool.
    cache: Mutex<pikevm::Cache>,
}
impl BoundedRegex {
    pub(super) fn is_match(&self, host: &str) -> bool {
        let mut cache = self
            .cache
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        self.regex.is_match(&mut cache, Input::new(host))
    }
}

pub(super) fn compile(pattern: &str) -> io::Result<BoundedRegex> {
    if pattern.len() > MAX_PATTERN_BYTES {
        return Err(limit());
    }
    let ast = ast::parse::ParserBuilder::new()
        .nest_limit(64)
        .build()
        .parse(pattern)
        .map_err(|_| unsupported())?;
    let mut replacements = Vec::new();
    audit(&ast, &mut replacements)?;
    replacements.sort_unstable_by_key(|(start, _, _)| *start);
    let mut translated = String::new();
    let mut copied = 0;
    for (start, end, replacement) in replacements {
        translated.push_str(&pattern[copied..start]);
        translated.push_str(replacement);
        copied = end;
    }
    translated.push_str(&pattern[copied..]);
    let regex = pikevm::PikeVM::builder()
        .thompson(
            thompson::Config::new()
                .nfa_size_limit(Some(REGEX_NFA_BYTES))
                .which_captures(WhichCaptures::None),
        )
        .syntax(regex_automata::util::syntax::Config::new().nest_limit(128))
        .build(&translated)
        .map_err(|_| unsupported())?;
    let nfa = regex.get_nfa();
    // The explicit PikeVM has no DFA or per-thread pool. Its active sets
    // scale only with NFA states, not haystack length. Account separately
    // for the epsilon stack: the crate's memory_usage reports stack len,
    // which is zero between searches, rather than retained Vec capacity.
    // Each epsilon edge is expanded at most once per closure; four usize
    // words per frame and doubled capacity cover the pinned implementation.
    let edges = nfa
        .states()
        .iter()
        .map(|state| match state {
            State::Union { alternates } => alternates.len(),
            State::BinaryUnion { .. } => 2,
            State::Capture { .. } => 1,
            _ => 0,
        })
        .sum::<usize>();
    let cache_bound = (nfa.states().len() + 1) * 8 * size_of::<usize>()
        + (edges + 1).max(4) * 8 * size_of::<usize>();
    if nfa.memory_usage() > REGEX_NFA_BYTES || cache_bound > REGEX_CACHE_BYTES {
        return Err(limit());
    }
    let cache = regex.create_cache();
    Ok(BoundedRegex {
        regex,
        cache: Mutex::new(cache),
    })
}
type Replacement = (usize, usize, &'static str);
fn replace(span: &ast::Span, text: &'static str, out: &mut Vec<Replacement>) {
    out.push((span.start.offset, span.end.offset, text));
}
fn perl(class: &ast::ClassPerl, out: &mut Vec<Replacement>) {
    use ast::ClassPerlKind::*;
    let text = match (&class.kind, class.negated) {
        (Digit, false) => "[0-9]",
        (Digit, true) => "[^0-9]",
        (Space, false) => r"[\t\n\f\r ]",
        (Space, true) => r"[^\t\n\f\r ]",
        (Word, false) => "[0-9A-Za-z_]",
        (Word, true) => "[^0-9A-Za-z_]",
    };
    replace(&class.span, text, out);
}
fn audit(ast: &Ast, out: &mut Vec<Replacement>) -> io::Result<u32> {
    match ast {
        Ast::Empty(_) | Ast::Dot(_) => {}
        Ast::Literal(literal) => literal_allowed(literal)?,
        Ast::Flags(flags) => flags_allowed(&flags.flags)?,
        Ast::Assertion(assertion) => match assertion.kind {
            ast::AssertionKind::WordBoundary => replace(&assertion.span, r"(?-u:\b)", out),
            ast::AssertionKind::NotWordBoundary => replace(&assertion.span, r"(?-u:\B)", out),
            ast::AssertionKind::StartLine
            | ast::AssertionKind::EndLine
            | ast::AssertionKind::StartText
            | ast::AssertionKind::EndText => {}
            _ => return Err(unsupported()),
        },
        Ast::ClassUnicode(_) => return Err(unsupported()),
        Ast::ClassPerl(class) => perl(class, out),
        Ast::ClassBracketed(class) => class_allowed(&class.kind, out)?,
        Ast::Repetition(repetition) => {
            if matches!(*repetition.ast, Ast::Repetition(_)) {
                return Err(unsupported());
            }
            let nested = audit(&repetition.ast, out)?;
            let multiplier = match repetition.op.kind {
                ast::RepetitionKind::Range(
                    ast::RepetitionRange::Exactly(n)
                    | ast::RepetitionRange::AtLeast(n)
                    | ast::RepetitionRange::Bounded(_, n),
                ) => n,
                _ => 1,
            };
            let size = nested.checked_mul(multiplier).ok_or_else(unsupported)?;
            if size > 1000 {
                return Err(unsupported());
            }
            return Ok(size.max(1));
        }
        Ast::Group(group) => {
            match &group.kind {
                ast::GroupKind::NonCapturing(flags) => flags_allowed(flags)?,
                ast::GroupKind::CaptureName { name, .. } => {
                    if !name
                        .name
                        .bytes()
                        .all(|c| c.is_ascii_alphanumeric() || c == b'_')
                    {
                        return Err(unsupported());
                    }
                }
                ast::GroupKind::CaptureIndex(_) => {}
            }
            return audit(&group.ast, out);
        }
        Ast::Alternation(alternation) => {
            return alternation
                .asts
                .iter()
                .try_fold(1, |max, ast| audit(ast, out).map(|n| max.max(n)));
        }
        Ast::Concat(concat) => {
            return concat
                .asts
                .iter()
                .try_fold(1, |max, ast| audit(ast, out).map(|n| max.max(n)));
        }
    }
    Ok(1)
}
fn flags_allowed(flags: &ast::Flags) -> io::Result<()> {
    for item in &flags.items {
        if let ast::FlagsItemKind::Flag(flag) = item.kind {
            if !matches!(
                flag,
                ast::Flag::CaseInsensitive
                    | ast::Flag::MultiLine
                    | ast::Flag::DotMatchesNewLine
                    | ast::Flag::SwapGreed
            ) {
                return Err(unsupported());
            }
        }
    }
    Ok(())
}
fn literal_allowed(literal: &ast::Literal) -> io::Result<()> {
    if matches!(
        literal.kind,
        ast::LiteralKind::Octal
            | ast::LiteralKind::HexFixed(
                ast::HexLiteralKind::UnicodeShort | ast::HexLiteralKind::UnicodeLong
            )
            | ast::LiteralKind::HexBrace(
                ast::HexLiteralKind::UnicodeShort | ast::HexLiteralKind::UnicodeLong
            )
    ) {
        return Err(unsupported());
    }
    Ok(())
}
fn class_allowed(class: &ast::ClassSet, out: &mut Vec<Replacement>) -> io::Result<()> {
    match class {
        ast::ClassSet::BinaryOp(_) => Err(unsupported()),
        ast::ClassSet::Item(item) => class_item_allowed(item, out),
    }
}
fn class_item_allowed(item: &ast::ClassSetItem, out: &mut Vec<Replacement>) -> io::Result<()> {
    match item {
        ast::ClassSetItem::Literal(literal) => literal_allowed(literal),
        ast::ClassSetItem::Range(range) => {
            literal_allowed(&range.start)?;
            literal_allowed(&range.end)
        }
        ast::ClassSetItem::Ascii(_) => Ok(()),
        ast::ClassSetItem::Perl(class) => {
            perl(class, out);
            Ok(())
        }
        ast::ClassSetItem::Union(union) => {
            for item in &union.items {
                class_item_allowed(item, out)?;
            }
            Ok(())
        }
        _ => Err(unsupported()),
    }
}
fn unsupported() -> io::Error {
    io::Error::new(
        io::ErrorKind::Unsupported,
        "unsupported or invalid GeoSite regular expression",
    )
}
