# mihomo-regexp

A bounded regexp2-compatible profile for the DNS Fake-IP rule matcher. It is
not a general replacement for Go regexp2 or a matcher for Unicode routing
metadata. The caller supplies the Go-compatible, ASCII DNS presentation form
of a validated question name, without a trailing dot. Non-ASCII input, literal
LF/CR, and presentation strings longer than 1024 bytes are rejected.

`CompiledRegexSet::compile` retains immutable bytecode and PikeVM NFAs only.
`bind` shares that code and creates independent caches and one reusable VM
scratch context for the runtime. Empty catalogs allocate no runtime mutex,
cache, or VM scratch. A bound catalog serializes scratch use under its private
mutex; matching never invokes a caller callback. No worker threads, dynamic
regex compilation, thread-local caches, or regex cache pools are used.

## Admitted grammar

ASCII literals (including ASCII-valued `\xHH`/`\uHHHH`), dot, ordinary bracket
classes/ranges, the Perl classes and word boundaries, concatenation,
alternation, ordinary and noncapturing groups, greedy/lazy repeats including
`{m,n}`, positive/negative lookahead, constant-width lookbehind, atomic groups,
numbered backreferences, and unique .NET-style named groups/references are
supported. Captures may appear in repetitions and assertions; they are not
blanket-rejected. Numeric references together with named groups are rejected
because the upstream parser disallows that combination and .NET group
numbering differs. Forward references and references to a still-open capture
(including self references) are rejected before activation. This checks textual
group closure; it does not require that a closed group participate on every
runtime branch. Local `i/m/s` flags are retained, including `(?-i:...)`.

Raw non-ASCII pattern text, escapes above ASCII, Unicode properties, class
subtraction, balancing captures, conditionals, duplicate named groups,
variable-length lookbehind, unsupported flags, and Rust/Oniguruma-only syntax
are rejected before activation. The profile does not silently reinterpret
these as a rule miss. A successful upstream parse alone is not admission: a
bounded lexical audit checks the original grammar before upstream parsing,
including huge numeric backreferences (both direct and numeric `\k` forms)
and counted repeats. Width propagation through repeated backreferences uses
checked addition/multiplication, independently of syntactic repeat budgets;
overflow becomes `CompileLimit` on both 32-bit and 64-bit targets.

The case profile is exact on the admitted ASCII pattern and input. Literal
case-insensitivity becomes explicit ASCII pairs; delegated classes use ASCII
case semantics. This avoids treating Rust Unicode simple-fold as Go
`unicode.ToLower`. Classes and word boundaries have the same ASCII projection
as regexp2, including vertical tab in `\s`. DNS presentation contains no
literal LF, so end-anchor final-LF differences do not arise.

## Resource contract

The whole catalog admits at most 64 patterns, 4096 bytes per source, 1024 AST
nodes, depth 32, 16 captures, 16 delegates, and bounded repeat expansion 4096.
Counted endpoints are at most 1024. Each delegate NFA is limited to 64 KiB;
each expression's retained compiled code is limited to 128 KiB, and total
compiled code to 4 MiB. Explicit PikeVM cache allowances are at most 64 KiB
per expression and 512 KiB per catalog. The shared VM scratch is at most
256 KiB: at most 2048 branches, 4096 old-save records, and 1024 save slots.
Limits are checked before vector growth, and compile emission checks budgets
before adding code; a rejected next delegate can temporarily allocate at
most one additional, independently size-limited NFA.

A `QueryBudget` starts with 4,000,000 weighted units shared with ordinary local
rules via `spend`. Each regex call also has a 1,000,000-unit cap. Dispatch,
byte comparisons, state scans/restoration, and loop work are charged before
work. Delegate search charges a conservative bound from actual NFA
states/edges, remaining input bytes and capture-slot count before entering the
PikeVM. Resource exhaustion returns a fixed typed error, never `false`.
This is an algorithmic work budget, not a wall-clock deadline or accounting
for an external rule provider's own algorithms. Candidate and active reload
generations must both be accounted for by their owner.

## Source and tests

The private backend is derived from `fancy-regex` 0.16.2 (MIT), from the local
crates.io cache. Its complete original archive is retained as
`vendor/fancy-regex-0.16.2/upstream.crate`, and `UPSTREAM-SHA256.json` identifies
original source files. License and upstream README are retained. The embedded
source changes `crate::` paths to its private module and disables the original
unit-test modules, which target the original standalone public crate API.
Those tests are preserved as source/provenance rather than claimed as run.
Upstream dependency unit tests are not part of this workspace acceptance;
the original upstream unit suite has not been executed by this task.
The project API is exercised by `src/tests.rs` and the active
`bounded_resource_tests` in the patched VM; these are not disabled.

The backend patches propagate compile options into hard-expression delegates,
replace their meta-engine pool with immutable PikeVM code and explicit caches,
add checked code/storage/work limits, reuse VM scratch, and replace the
non-ASCII backreference dynamic-compilation fallback with ASCII comparison.
The matcher body and analysis/compiler remain derived from the upstream
engine. Regular delegates preserve capture slots; an absent capture does not
clear an earlier participating .NET-style capture.

The first batch of functional expectations comes from the existing real Go
DNS probe at mihomo revision `ac017cdd246ce8bd547653d927e7bf77d7ee73d5`,
`target/fakeip-rule-stage-go-probe-result.json` (fixture inputs SHA-256
`6fc4588490241c94827243a1c86d405dbaef660cfe0e675cfe1d8092033f9562`). The
fixture's YAML escaping is removed when extracting the engine payload.
Additional tests cover captures, inline flags, bounds before parsing,
independent bind state, concurrent calls, and recovery after exhaustion.
Source creation is not a claim that these tests have passed; the parent task
runs the repository's single coordinated Cargo validation after source freeze.
