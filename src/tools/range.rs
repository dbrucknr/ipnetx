use crate::{interfaces::IpAddress, range::IpRange};

/// Extends `last` to cover `range` if the two overlap or are adjacent,
/// returning `true` if it did. `range` must not start before `last`.
#[inline]
fn absorb<A: IpAddress>(last: &mut IpRange<A>, range: IpRange<A>) -> bool {
    if range.start().to_u128() > last.end().to_u128().saturating_add(1) {
        return false;
    }
    *last = IpRange::new(last.start(), last.end().max(range.end()));
    true
}

/// Appends `range` to a normalized `out`, merging it into the last range if
/// the two overlap or are adjacent, so that `out` stays normalized.
///
/// The caller must push ranges in ascending order of start address.
#[inline]
pub(crate) fn push_coalesced<A: IpAddress>(out: &mut Vec<IpRange<A>>, range: IpRange<A>) {
    if !out.last_mut().is_some_and(|last| absorb(last, range)) {
        out.push(range);
    }
}

/// Collapses adjacent and overlapping spans in a **sorted** vector, in place.
///
/// The caller must guarantee that `ranges` is sorted by start address. The
/// result reuses the input's allocation: no second buffer is allocated.
pub(crate) fn merge_sorted<A: IpAddress>(mut ranges: Vec<IpRange<A>>) -> Vec<IpRange<A>> {
    let Some(&first) = ranges.first() else {
        return ranges;
    };
    // `ranges[..len]` holds the merged ranges before `open`, the one still
    // growing. Keeping `open` in a local rather than in the vector avoids
    // re-reading the slot just written on every merge. Each write lands at
    // or before the index being read, so no unread range is overwritten.
    let mut open = first;
    let mut len = 0;
    for read in 1..ranges.len() {
        let range = ranges[read];
        if !absorb(&mut open, range) {
            ranges[len] = open;
            len += 1;
            open = range;
        }
    }
    ranges[len] = open;
    ranges.truncate(len + 1);
    ranges
}

pub(crate) fn normalize<A: IpAddress>(mut ranges: Vec<IpRange<A>>) -> Vec<IpRange<A>> {
    ranges.sort_unstable_by_key(|range| range.start());
    merge_sorted(ranges)
}
