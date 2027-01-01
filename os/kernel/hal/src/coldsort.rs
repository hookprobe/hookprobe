// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! Small sorts for lists that a person waits for: the rows of a page, a policy file of a few hundred lines. `core`'s
//! sorts are built for speed and cost 3 to 8 KB of code for every type they are used with; these cost about 300 bytes.
//! Not for the address and domain lists (tens of thousands of entries): those keep `sort_unstable`.
//!
//! `less` that is no order gives some order of the same values, never a panic, a lost value or an endless loop.

/// Heap sort: `v` in the order of `less`, n log n in the worst case, no memory. Equal values may change places.
#[inline(never)]
pub fn sort_by<T>(v: &mut [T], less: impl Fn(&T, &T) -> bool) {
    let n = v.len();
    // first n/2 steps make the heap, then n steps take the largest to the end
    for i in (0..n + n / 2).rev() {
        let (mut at, end) = if i >= n {
            (i - n, n)
        } else {
            v.swap(0, i);
            (0, i)
        };
        loop {
            let mut child = 2 * at + 1;
            if child >= end {
                break;
            }
            if child + 1 < end && less(&v[child], &v[child + 1]) {
                child += 1;
            }
            if !less(&v[at], &v[child]) {
                break;
            }
            v.swap(at, child);
            at = child;
        }
    }
}

/// Insertion sort: equal values keep their order. For a short list only (n² steps when it is unsorted).
#[inline(never)]
pub fn stable_by<T>(v: &mut [T], less: impl Fn(&T, &T) -> bool) {
    for i in 1..v.len() {
        let mut j = i;
        while j > 0 && less(&v[j], &v[j - 1]) {
            v.swap(j, j - 1);
            j -= 1;
        }
    }
}

#[cfg(test)]
mod tests {
    extern crate std;
    use super::*;
    use std::vec::Vec;

    fn values(n: usize, seed: u32, span: u32) -> Vec<(u32, usize)> {
        let mut x = seed | 1;
        (0..n)
            .map(|i| {
                x ^= x << 13;
                x ^= x >> 17;
                x ^= x << 5;
                (x % span, i)
            })
            .collect()
    }

    #[test]
    fn every_length_and_many_equal_values() {
        for n in 0..200 {
            for span in [1, 3, 50, u32::MAX] {
                let start = values(n, 77 + n as u32, span);
                let mut want: Vec<u32> = start.iter().map(|x| x.0).collect();
                want.sort();
                let mut v = start.clone();
                sort_by(&mut v, |a, b| a.0 < b.0);
                assert_eq!(v.iter().map(|x| x.0).collect::<Vec<_>>(), want, "n {n} span {span}");
                let mut seen: Vec<usize> = v.iter().map(|x| x.1).collect();
                seen.sort();
                assert!(seen.iter().enumerate().all(|(i, x)| i == *x), "a value was lost");
                // the stable one: the whole pair is in order, as equal values keep theirs
                let mut s = start;
                stable_by(&mut s, |a, b| a.0 < b.0);
                assert!(s.windows(2).all(|w| w[0] <= w[1]) && s.len() == n);
            }
        }
    }

    #[test]
    fn sorted_reversed_and_largest_first() {
        let mut up: Vec<u32> = (0..1000).collect();
        sort_by(&mut up, |a, b| a < b);
        assert!(up.windows(2).all(|w| w[0] < w[1]));
        sort_by(&mut up, |a, b| b < a);
        assert!(up.windows(2).all(|w| w[0] > w[1]));
        stable_by(&mut up, |a, b| a < b);
        assert!(up.windows(2).all(|w| w[0] < w[1]));
    }

    #[test]
    fn a_comparison_that_is_no_order_ends_and_loses_nothing() {
        let mut v = values(300, 5, 1000);
        let c = std::cell::Cell::new(0u32);
        sort_by(&mut v, |_, _| {
            c.set(c.get().wrapping_mul(1_103_515_245).wrapping_add(12_345));
            c.get() & 0x10000 != 0
        });
        let mut seen: Vec<usize> = v.iter().map(|x| x.1).collect();
        seen.sort();
        assert!(seen.iter().enumerate().all(|(i, x)| i == *x));
        let mut v = values(50, 5, 1000);
        stable_by(&mut v, |_, _| true);
        assert_eq!(v.len(), 50);
    }
}
