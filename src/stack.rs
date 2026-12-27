//! Wipes what a call leaves on the stack.
//!
//! The code here and in the crates wipes its variables. It cannot wipe what the
//! compiler adds to them: spilled registers, the old places of values that were
//! moved, the working state of Keccak, of a curve or of a cipher. That memory
//! keeps its content after a function has returned, until another function uses
//! it. So the bindings run their work through [`run_and_wipe`], which fills the
//! part of the stack that the work has used with zeros afterwards.
//!
//! This needs no `unsafe`. A function that is called where the work was called
//! gets the same memory, so all it has to do is to have an array that is large
//! enough. Registers are not wiped, and neither is what `work` returns:
//! secrets in it have to be on the heap, as `Zeroizing`.

use std::hint::black_box;

const KIB: usize = 1024;

/// The same call uses up to seven times as much stack in a debug build.
const BUILD_FACTOR: usize = if cfg!(debug_assertions) { 6 } else { 1 };

// How much is wiped after each kind of call. It has to be more than the call
// uses, and hardly more: Python lets a program recurse until little of the stack
// is left, and wiping more than there is kills the process. The uses named below
// were measured with a release build for x86_64. test_stack_copies.py fails if
// a call goes further down than its size, in the build that the test runs on.

/// For `seal`, `open` and `export` of an HPKE context, which use up to 5.6 KiB.
pub(crate) const HPKE_MESSAGE: usize = 8 * KIB * BUILD_FACTOR;
/// For ML-KEM, the hybrids, the TLS groups and the setup of HPKE, which use up to
/// 18.5 KiB, and for Kyber512 and Kyber768, which use up to 22.4 KiB.
pub(crate) const KEM: usize = 24 * KIB * BUILD_FACTOR;
/// For Kyber1024, which uses up to 32.3 KiB.
pub(crate) const KYBER1024: usize = 34 * KIB * BUILD_FACTOR;

/// How much further down the work starts than `wipe`. The return address and
/// the saved registers of `wipe` are above its array and take up less than this,
/// so the array covers the work from its first byte on.
const GAP_BYTES: usize = 256;

/// Runs `work`, and fills the `BYTES` of the stack that it has used with zeros,
/// also when it panics.
pub(crate) fn run_and_wipe<const BYTES: usize, T>(work: impl FnOnce() -> T) -> T {
    let _wipe = WipeOnDrop::<BYTES>;
    run_below_gap(work)
}

struct WipeOnDrop<const BYTES: usize>;

impl<const BYTES: usize> Drop for WipeOnDrop<BYTES> {
    fn drop(&mut self) {
        wipe::<BYTES>();
    }
}

/// The compiler has to write the whole array, because `black_box` could read it.
#[inline(never)]
fn wipe<const BYTES: usize>() {
    let _ = black_box(&mut [0u8; BYTES]);
}

#[inline(never)]
fn run_below_gap<T>(work: impl FnOnce() -> T) -> T {
    let mut gap = [0u8; GAP_BYTES];
    let _ = black_box(&mut gap);
    let result = run(work);
    // Used again, so that it has a place on the stack while `work` runs.
    let _ = black_box(&mut gap);
    result
}

/// `work` is inlined here and not in `run_below_gap`, whose frame is not wiped
/// completely.
#[inline(never)]
fn run<T>(work: impl FnOnce() -> T) -> T {
    work()
}

#[cfg(test)]
#[cfg(target_os = "linux")]
mod tests {
    use super::*;
    use std::fs::File;
    use std::os::unix::fs::FileExt;

    /// A value that is on the stack only where `fill` has put it.
    const MARK: u64 = 0x5bd1_e995_9d1c_7f3b;
    const MARKS_PER_CALL: usize = 64;
    /// Deep enough to use most of the wiped part, with room for the frames.
    const CALLS: usize = KEM / 2 / (MARKS_PER_CALL * size_of::<u64>());
    /// The reading uses the stack too. The work starts this much further down, and
    /// only that part is read.
    const OUT_OF_REACH: usize = 4 * KIB;

    /// Leaves marks on the stack from here down.
    #[inline(never)]
    fn fill(calls: usize) -> u64 {
        let marks = black_box([black_box(MARK); MARKS_PER_CALL]);
        if calls == 0 {
            return marks[0];
        }
        fill(calls - 1) ^ marks[MARKS_PER_CALL - 1]
    }

    #[inline(never)]
    fn further_down(work: impl FnOnce()) {
        let mut distance = [0u8; OUT_OF_REACH];
        let _ = black_box(&mut distance);
        work();
        let _ = black_box(&mut distance);
    }

    /// How many marks are on the stack, where `work` was, after it. It compares
    /// inverted values, because a panic goes on after the wipe and saves the
    /// registers of its callers on the stack: `MARK` must not be in one of them.
    fn marks_after(work: impl FnOnce()) -> usize {
        let memory = File::open("/proc/self/mem").unwrap();
        let mut below = vec![0u8; KEM];
        let here = 0u8;
        let start = (&raw const here).addr() - OUT_OF_REACH - below.len();
        further_down(work);
        memory.read_exact_at(&mut below, start as u64).unwrap();
        let inverted = black_box(!MARK).to_ne_bytes();
        let is_mark = |w: &&[u8]| w.iter().zip(inverted).all(|(a, b)| black_box(!*a) == b);
        below.windows(inverted.len()).filter(is_mark).count()
    }

    /// One test, because threads can get the stack of an earlier one. The run
    /// without the wipe comes last, because its marks stay.
    #[test]
    fn nothing_of_the_work_is_left() {
        let work = || {
            let _ = black_box(fill(black_box(CALLS)));
        };
        assert_eq!(marks_after(|| run_and_wipe::<KEM, _>(work)), 0);
        let panics = || {
            let result = std::panic::catch_unwind(|| {
                run_and_wipe::<KEM, _>(|| {
                    work();
                    panic!("on purpose");
                })
            });
            assert!(result.is_err());
        };
        assert_eq!(marks_after(panics), 0, "after a panic");
        assert!(marks_after(work) > CALLS, "the reading finds what is left");
    }

    #[test]
    fn the_result_comes_back() {
        assert_eq!(run_and_wipe::<KEM, _>(|| vec![1u8, 2, 3]), [1, 2, 3]);
    }
}
