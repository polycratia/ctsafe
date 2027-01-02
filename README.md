# ctsafe

Comparisons that do not leak through timing, and erasure the optimizer is not
allowed to delete.

Two bugs, both older than most of the code that still contains them:

```cpp
if (memcmp(mac, expected, 16) == 0) { ... }   // CWE-208
```

`memcmp` returns as soon as two bytes differ. Someone who can time the call
learns how many leading bytes they guessed correctly, and recovers the tag one
byte at a time.

```cpp
memset(key, 0, sizeof key);   // CWE-14, at the end of a function
```

The compiler can see the buffer is dead afterwards and delete the store
entirely, leaving the key in memory for a core dump or the next allocation to
find.

Neither needs a clever fix. Both need a fix the compiler is not permitted to
undo.

```console
$ make demo
correct tag            accepted=1
wrong in the last byte accepted=0
wrong in the first     accepted=0
  (all three read all 16 bytes; memcmp would not)

key before erase       zero=0
key after erase        zero=1
  (erased with explicit_bzero; at -O2 a plain memset would be free to vanish)
```

## Use

```cpp
#include "ctsafe/ctsafe.hpp"

// Spans: both lengths travel with the data, so the size is never retyped.
if (ctsafe::equals(expected_tag, presented_tag)) { /* accept */ }

// Or a pointer and a length, when that is what the caller has.
if (ctsafe::equals(mac, expected, 16)) { /* accept */ }

// The answer as a mask instead of a bool, for a caller whose next step is
// arithmetic: the mask decides which bytes land, and the same stores happen
// whichever way it went.
ctsafe::mask accepted = ctsafe::equals_mask(expected_tag, presented_tag);
ctsafe::copy_if(accepted, session_key, derived_key, 32);
ctsafe::select(accepted, out, derived_key, fallback_key, 32);

// Ordering over two equal-width big-endian magnitudes, also 0xFF or 0x00.
ctsafe::mask below = ctsafe::less_than(a, b, 32);
ctsafe::select(below, smaller, a, b, 32);

// The ladder step: exchange the two buffers when the mask is set, and rewrite
// both unchanged when it is clear, with the same stores either way.
ctsafe::swap_if(below, a, b, 32);

// And the bridge from a bool a caller already holds, when the condition came
// from somewhere else entirely.
ctsafe::copy_if(ctsafe::mask_from_bool(allowed), session_key, derived_key, 32);

ctsafe::erase(key);                // a vector, string, std::array or C array
ctsafe::is_zero(key);              // the same length, read off the same buffer
ctsafe::erase_object(session);     // size taken from the type, not retyped
ctsafe::erase_backend_name();      // which routine that erase actually called
```

Bytes that must not outlive the scope holding them get a guard. It erases on
the way out, and the two spellings that leak a secret by accident do not
compile:

```cpp
{
    ctsafe::secret_span secret(key);      // key is a std::array, vector, or C array

    sign(message, secret.data(), secret.size());
    if (ctsafe::equals(secret, presented)) { /* accept */ }

    // secret == presented;   // deleted: that comparison is memcmp underneath
    // std::cerr << secret;   // deleted: a secret does not go to a log
}   // key is zero here
```

When there is no buffer to guard yet, `secret_buffer` allocates one and owns it:

```cpp
{
    ctsafe::secret_buffer secret(32);     // allocated zeroed, at a fixed size
    if (secret.empty()) { /* the allocation failed; nothing here throws */ }

    derive(secret.data(), secret.size());
}   // erased, then freed
```

Header-only, C++17, no exceptions, and no allocation outside `secret_buffer`.

## What it actually guarantees

**The comparison reads every byte before deciding anything.** No branch depends
on the contents, and the accumulated difference passes through a compiler
barrier so the loop cannot be short-circuited.

**The answer comes back as a mask, not only as a bool.** `equals_mask` and
`less_than` return 0xFF or 0x00 by arithmetic over the barriered accumulator, so
a caller staying branch-free is never handed a value whose only remaining use is
a test. `equals` is `equals_mask` with that test moved to the one place a bool is
wanted, so the two cannot disagree about an answer. `less_than` subtracts the two
magnitudes least significant byte first and carries the borrow out of each byte
into the next, so the borrow out of the top byte is the answer and the chain runs
its full length whatever the values are — the property a lexicographic compare
does not have. The widths must match and are the caller's, which is why there is
no span overload for it: these are magnitudes rather than strings, so two
different widths is a question about the widths, and an overload answering it
would have to invent which side was padded.

**The choice does not branch on the mask.** `select`, `copy_if` and `swap_if`
read both sides and write every byte they touch whichever way the mask goes, so
a rejected copy costs the same stores as an accepted one and an exchange that
did not happen costs the same as one that did — `swap_if` masks the difference
between two bytes before folding it back into both of them, so both buffers are
rewritten either way and only the values stored differ. The mask itself passes
through a value barrier first, so the compiler cannot discover what it holds and
rewrite the loop as a branch around a `memcpy` — which would put back exactly
the leak the mask removed. That barrier is an `asm` block on GCC and Clang and a
`volatile` round-trip everywhere else, which a conforming implementation has to
perform as written; there is no build in which the mask reaches the loop as a
value the optimizer can read.

**The erasure is emitted.** `erase` calls the routine the platform already
provides for exactly this, and only argues with the optimizer itself when there
is none:

| Platform | `erase` calls |
|---|---|
| Windows | `SecureZeroMemory` |
| glibc >= 2.25, OpenBSD, FreeBSD | `explicit_bzero` |
| Annex K available (`__STDC_LIB_EXT1__`) | `memset_s` |
| anything else | stores through a `volatile` pointer |

Every path ends in a compiler barrier — an empty `asm` block with a memory
clobber on GCC and Clang, `_ReadWriteBarrier()` on MSVC — so the buffer cannot
be treated as dead across the call. Which row a build took is reported by
`ctsafe::erase_backend_name()`, because a guarantee you have to guess at is not
one. The suite runs at `-O0`, `-O2` and `-O3` as well as under the sanitizers,
because an erasure that only survives at `-O0` is precisely the bug — and `make
test` runs it twice, once for the rows this platform selected and once with
`CTSAFE_PORTABLE`, which forces the bottom row of every table.

**The erase covers the secret or does not compile.** Over a range or a C array,
`erase` reads the length off the buffer, and refuses one it cannot write or whose
elements are wider than a byte. `erase_object` accepts only trivially copyable
types: clearing a `std::vector` as an object would zero its pointer and leave the
secret in the allocation, so that is a build error. A struct holding a raw
pointer is still trivially copyable, and what it points at is not cleared.

**The guard erases once, on the way out of the scope it was declared in.**
`secret_span` holds a pointer and a length, not the buffer, and the erase
belongs to exactly one span: moving it hands the duty over and leaves the source
empty, so nothing is cleared twice and nothing is left behind. `erase_now()`
clears early; `release()` hands the duty back to the caller.

**The owning buffer erases before it frees.** `secret_buffer` allocates once and
never grows, so no reallocation leaves a copy of the secret in a freed block.
It is move-only, and destruction, `reset()` and being assigned over all pass
through the same erase before the memory goes back to the allocator.
`erase_now()` clears the bytes and keeps the allocation for the next secret.
There is no `release()`: the allocation can move to another `secret_buffer`, not
out to a caller. `==` and `<<` are deleted here too.

On Windows the header includes `<windows.h>` to reach `SecureZeroMemory`; define
`CTSAFE_NO_WINDOWS_H` to keep it out of the translation unit and take the
fallback instead. Defining `CTSAFE_PORTABLE` takes every fallback at once — no
platform routine, no compiler barrier, the mask hidden by the `volatile`
round-trip — which is the shape a compiler this header does not recognise would
get, and the build `make test` runs second.

## Constant time at the source, and the part the CPU keeps

"Constant time" is not one property. It is a claim that has to survive three
layers, and only the first two are within reach of a portable header.

**The source — decided here, and readable.** No branch and no memory address
depends on a secret value. `equals_mask` accumulates every byte and decides
afterwards, `less_than` carries a borrow through all of them in the same order
whatever they hold, `select`, `copy_if` and `swap_if` are arithmetic over both
sides, and nothing here indexes a table with a secret, which is the shape that
turns a cache into an oracle. This layer is settled by the code in front of you,
and reading it is how you check it.

**The compiler — held at two named points.** Two rewrites undo the source:
deleting a store to a buffer nothing reads again, and recognising a mask well
enough to replace the arithmetic with a branch around a `memcpy`. Both are
blocked where they would happen — `detail::keep` after an erase or a comparison,
`detail::hide` before a masked loop — and both are checked rather than asserted:
`make disasm` reads the emitted erase, `make timing` puts a clock on the masked
copy, the masked swap and both comparisons. Everything else a compiler may do is
still permitted. Vectorising the loop, unrolling it, spilling the accumulator,
reordering the two loads: none of those makes the work depend on the values, but
nothing here verifies that for your compiler either. The instruction stream is
the only authority, and the check in this repository reads it for `erase` alone.

**The CPU — out of reach, and no version of this header changes that.**

| What the hardware decides | What the source can say about it |
|---|---|
| Cache and TLB residency | The addresses touched are the whole buffer, in order, never an index derived from a secret. Whether those lines were already resident is settled before the call. |
| Branch prediction | There is no secret-dependent branch left to mispredict; the loop's own exit is predicted the same way whichever class the input belonged to. |
| Speculative and transient execution | Spectre-class leaks read past the architectural argument entirely. Mitigation belongs to microcode, the kernel and the build flags, not to a comparison loop. |
| Instruction latency by operand | The routines use xor, and, or, a subtract and a shift by a constant, over bytes — fixed latency on mainstream cores. On a core where they are not, the claim fails and this header cannot tell you so. |
| Frequency scaling (Hertzbleed), SMT neighbours, interrupts | Data-dependent frequency and shared-core contention are timing channels the process can neither observe nor suppress. The harness crops that noise; the code cannot remove it. |
| Power, EM and acoustic channels | Not timing at all, and entirely outside the scope of anything written here. |

So the claim in its honest form: *this source does not ask for a data-dependent
path, and the two compiler rewrites that would create one are blocked and
checked.* Turning that into "this binary runs in constant time on this core"
takes reading the disassembly your compiler produced and knowing the latencies
of the CPU that will run it. Where that is not enough — a cipher core, a
bignum ladder, a target with a published attack — the answer is a verified
implementation for that machine, not a portable header.

## Checking that the store survived

A test can only see the zeroes, and it reads them back — which is exactly the
case the optimizer is not allowed to delete. Nothing in a test says what happens
in the function that clears a buffer and then returns. `make disasm` reads the
instructions instead: three functions that differ only in how they clear a
buffer nothing touches afterwards, compiled at each level and counted.

```console
$ make disasm
ctsafe erase disassembly: c++ at -O0 -O2 -O3, read with objdump

-O0
  no erase, the floor     23 instructions
  ctsafe::erase           27 instructions  calls ctsafe::erase(void*, unsigned long)
  memset, the control     27 instructions
  emitted; at -O0 nothing is deleted, so this level decides nothing

-O2
  no erase, the floor     11 instructions
  ctsafe::erase           14 instructions  calls explicit_bzero
  memset, the control     11 instructions
  emitted, and the control was deleted: the check can tell the two apart

-O3
  no erase, the floor     11 instructions
  ctsafe::erase           14 instructions  calls explicit_bzero
  memset, the control     11 instructions
  emitted, and the control was deleted: the check can tell the two apart

ctsafe erase disassembly: 3 levels, 0 unexpected
```

The control is the reason the other two rows mean anything, the same way the
timing harness measures `memcmp`. A `memset` over a dead buffer is a store that
*should* disappear, so a run where it did not is a run that would have reported
the naive spelling as safe; it says it was blind and exits non-zero rather than
passing. What the check covers is `erase`, on the build in front of you, at the
levels in `OPT_LEVELS` — not the comparisons, whose instruction stream still has
to be read by hand.

## Putting the timing claim on a clock

`make timing` runs the routines past a statistical harness in the shape of
dudect (Reparaz, Balasch and Verbauwhede, *dude, is my code constant time?*,
2016). Each case times one operation over two classes of input — equal against
one differing byte, a difference in the first byte against the last, the same
split for `less_than` where the borrow chain has to run its full length either
way, all zero against a single set bit, a mask set against a mask clear for the
conditional copy and again for the conditional swap — drawing the class at
random before every measurement so that drift cannot line up with one class.
The slow tail where the scheduler lives is cropped at a hundred percentiles,
Welch's t-test is applied to each crop, and the largest `|t|` decides. Above 10
is a difference; the process exits non-zero, so an unattended run fails rather
than printing a number nobody reads.

```console
$ make timing
ctsafe timing: 6 rounds x 20000 measurements x 4 executions, 1024-byte buffers

equals: equal vs one differing byte
  max |t| = 1.84 across 101 crops, 120000 measurements, 6 rounds
  no difference at |t| > 10 - consistent with constant time

...

less_than: a difference in the first byte vs the last
  max |t| = 2.31 across 101 crops, 120000 measurements, 6 rounds
  no difference at |t| > 10 - consistent with constant time

...

swap_if: the mask set vs clear
  max |t| = 2.07 across 101 crops, 120000 measurements, 6 rounds
  no difference at |t| > 10 - consistent with constant time

control - memcmp: equal vs a difference in the first byte
  max |t| = 148.02 across 101 crops, 20000 measurements, 1 rounds
  difference found, which is what this case is for

...

ctsafe timing: 8 cases, 0 unexpected
```

The last two cases are the reason the others are worth reading. A harness that
finds nothing is either measuring a constant-time routine or measuring nothing
at all, and from outside the two look identical, so the suite also measures two
known leaks that have to come out significant. `memcmp` is the control for the
comparisons. `if (mask) memcpy(...)` is the control for the masked copy: the
branch `copy_if` exists to avoid, timed over the same two classes, a mask set
against a mask clear. When either one does not separate its classes, the run
says it was blind and exits non-zero instead of saying it passed.

The binary is built at `-O2` and without the sanitizers, because both `-O0` and
the instrumentation would time something other than what ships. A case that
lands on the wrong side is measured once more with a different seed, since a
loaded machine produces a large `t` without any help from the code, and only the
repeat counts. A `|t|` between 5 and 10 is reported as worth a longer run:
`make timing ROUNDS=40`.

What a clean run establishes is bounded by the machine that produced it: this
build, this core, this load, this seed. It is evidence that no difference large
enough to find was there to find, not evidence that none exists.

## What it does not guarantee, stated plainly

**It is not proof of constant time.** A unit test cannot demonstrate that, and
neither can a header; the three layers above say which part is held where. The
timing harness tries to *disprove* the claim on the machine in front of you and
reports how hard it tried, which is a different and weaker thing than a proof.
What this gives you is source that does not *ask* the compiler to leak, a
barrier that stops the two specific optimisations that break these routines, and
a clock pointed at the result.

**A mask is 0xFF or 0x00, and nothing else.** `select`, `copy_if` and `swap_if`
are arithmetic, not a test: handed 0x01 they mix the two sides bit by bit
instead of rejecting it. Masks come from `eq`, `equals_mask`, `less_than` or
`mask_from_bool`; a value invented elsewhere is a bug no amount of checking
inside the loop could catch without branching on it.

**The length is not secret.** The span overload accepts anything with `data()`
and `size()` — `std::array`, `std::vector`, `std::string`, a C array,
`std::span` on C++20 — and answers `false` or 0x00 on a size mismatch before a
byte is read. Buffers of different lengths are a structural error, not a guess
to protect, and reading the shorter one past its end would be worse than the
leak being avoided. `less_than` has no span overload at all: an ordering between
two widths is a question about the widths, and the caller is the only one who
knows which side was padded.

**Overlap is the caller's to get right.** `select` may write into exactly one of
its inputs, and `swap_if` accepts the same buffer as both sides, where it
exchanges nothing. Two buffers that *partially* overlap are undefined for both:
the loop would read bytes it has already rewritten, and no amount of masking
makes that answer right.

**Erasing a buffer does not erase its copies.** No routine in the table above
reaches a register spill, a block that `realloc` moved, or a page the kernel has
already written to swap. Erase clears the bytes you name, at the moment you name
them — for a vector that is `size()` bytes, not `capacity()`. Keeping the secret
from being duplicated in the first place is the caller's problem.

**`secret_span` narrows the mistake rather than closing it.** Deleting `==` and
`<<` stops the two spellings that actually appear in code; `memcmp(secret.data(),
...)` and `printf("%s", secret.data())` are still there to be written, because a
type that hid its bytes entirely could not be used to sign anything. It is also
a guard, not a container: the buffer belongs to whoever declared it, the erase
happens when the guard dies rather than when the buffer does, and the
constructors are explicit so a buffer passed to a function cannot be wrapped
into a temporary that erases it at the end of the statement.

**`secret_buffer` reports a failed allocation only if you ask.** It is left
empty, and `empty()` is how a caller finds out. Skipping that check matters: two
empty buffers compare equal, because there is no byte in which they differ. The
memory is also ordinary heap memory — not locked against swap, not excluded from
a core dump, not fenced by guard pages — and the erase runs in the destructor,
so a process that is killed or calls `abort` never reaches it.

**The last row of the table is weaker than the others.** With no platform
routine and no barrier — a compiler that is neither GCC, Clang nor MSVC, or any
build with `CTSAFE_PORTABLE` — the `volatile` stores stand on their own: a
conforming implementation must emit them, but `detail::keep` is a no-op there,
so nothing else argues with the optimizer about the buffer being dead. The mask
is not in that position; it goes through a `volatile` round-trip the
implementation must also perform. That fallback is deliberate, named by
`erase_backend_name()`, exercised by `make test` rather than described, and
marked in the source rather than silently pretended away.

## Status

Small on purpose, and unlikely to grow much.

| | |
|---|---|
| Implemented | byte masks (`eq`, `select`, `mask_from_bool`), branch-free `select` and `copy_if` over buffers, a branch-free `swap_if` that exchanges two buffers on a mask and rewrites both unchanged without it, constant-time `equals` over spans or a pointer and a length, mask-valued answers (`equals_mask`, and `less_than` over equal-width big-endian magnitudes) with `equals` rebuilt on top, `is_zero` over a span or a pointer and a length, non-removable `erase` over whole ranges or a pointer and a length and `erase_object` for trivially copyable types, both over the platform's own secure-zero routine, a `secret_span` guard that erases on scope exit and refuses comparison and streaming, a move-only `secret_buffer` that allocates its bytes zeroed and erases them before freeing, a `CTSAFE_PORTABLE` build that forces every fallback row, a dudect-style timing harness with known-leak controls for the comparison and the masked copy, a disassembly check that the erase is still in the instruction stream at `-O2` and `-O3` |

## Development

```bash
make test        # sanitizers, -O0, twice: this platform's rows and the forced fallbacks
make matrix      # the same suite at -O0, -O2 and -O3, where a naive erase vanishes
make disasm      # read the emitted erase and check the store is still there
make timing      # the timing harness, at -O2 and without the sanitizers
make demo
make check       # test, matrix, disasm and timing
```

## License

MIT

Maintained by [polycratia](https://polycratia.com).
