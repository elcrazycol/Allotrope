//! 256-bit sliding-window anti-replay filter for 48-bit packet numbers.

const WINDOW_BITS: u64 = 256;
const WINDOW_WORDS: usize = 4;

/// Anti-replay window.
///
/// Bit `i` represents packet number `max_pn - i` (0 = newest).
#[derive(Debug, Clone)]
pub struct ReplayWindow {
    max_pn: Option<u64>,
    bitmap: [u64; WINDOW_WORDS],
}

impl Default for ReplayWindow {
    fn default() -> Self {
        Self::new()
    }
}

impl ReplayWindow {
    pub fn new() -> Self {
        Self {
            max_pn: None,
            bitmap: [0; WINDOW_WORDS],
        }
    }

    /// Would this packet number be accepted? (does not mutate state)
    pub fn check(&self, pn: u64) -> bool {
        match self.max_pn {
            None => true,
            Some(max) => {
                if pn > max {
                    true
                } else {
                    let diff = max - pn;
                    diff < WINDOW_BITS && !self.test(diff)
                }
            }
        }
    }

    /// Try to accept a packet number. Returns `false` for duplicates/too-old.
    pub fn accept(&mut self, pn: u64) -> bool {
        match self.max_pn {
            None => {
                self.max_pn = Some(pn);
                self.bitmap = [0; WINDOW_WORDS];
                self.set(0);
                true
            }
            Some(max) if pn > max => {
                let shift = pn - max;
                self.shift_left(shift);
                self.max_pn = Some(pn);
                self.set(0);
                true
            }
            Some(max) => {
                let diff = max - pn;
                if diff >= WINDOW_BITS || self.test(diff) {
                    return false;
                }
                self.set(diff);
                true
            }
        }
    }

    fn test(&self, idx: u64) -> bool {
        let word = (idx / 64) as usize;
        let bit = (idx % 64) as u32;
        self.bitmap[word] & (1u64 << bit) != 0
    }

    fn set(&mut self, idx: u64) {
        let word = (idx / 64) as usize;
        let bit = (idx % 64) as u32;
        self.bitmap[word] |= 1u64 << bit;
    }

    fn shift_left(&mut self, shift: u64) {
        if shift >= WINDOW_BITS {
            self.bitmap = [0; WINDOW_WORDS];
            return;
        }
        let word_shift = (shift / 64) as usize;
        let bit_shift = (shift % 64) as u32;
        let old = self.bitmap;
        let mut new = [0u64; WINDOW_WORDS];
        for i in 0..WINDOW_WORDS {
            if i < word_shift {
                continue;
            }
            let src = i - word_shift;
            let mut val = old[src] << bit_shift;
            if bit_shift != 0 && src > 0 {
                val |= old[src - 1] >> (64 - bit_shift);
            }
            new[i] = val;
        }
        self.bitmap = new;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_in_order_and_rejects_duplicates() {
        let mut w = ReplayWindow::new();
        for pn in 0..100 {
            assert!(w.check(pn));
            assert!(w.accept(pn));
            assert!(!w.accept(pn));
            assert!(!w.check(pn));
        }
    }

    #[test]
    fn handles_reordering_within_window() {
        let mut w = ReplayWindow::new();
        assert!(w.accept(100));
        assert!(w.accept(98));
        assert!(w.accept(99));
        assert!(!w.accept(99));
        assert!(w.check(90));
        assert!(w.accept(90));
        assert!(w.accept(355)); // max advances by 255: PN 100 is now at bit 255
        assert!(!w.accept(99)); // 355-99=256 -> outside window
        assert!(!w.accept(100)); // 355-100=255 -> inside but already seen
        assert!(w.accept(101)); // inside, never seen before
    }

    #[test]
    fn rejects_too_old() {
        let mut w = ReplayWindow::new();
        assert!(w.accept(1000));
        assert!(!w.check(744)); // diff == 256
        assert!(!w.accept(744));
        assert!(w.check(745)); // diff == 255
        assert!(w.accept(745));
        assert!(w.accept(2000));
        assert!(!w.accept(745));
        assert!(!w.accept(1000));
    }

    #[test]
    fn large_jump_resets_window() {
        let mut w = ReplayWindow::new();
        assert!(w.accept(1));
        assert!(w.accept(1_000_000));
        assert!(!w.accept(1));
        assert!(w.accept(999_745)); // diff 255
        assert!(!w.accept(999_744)); // diff 256
    }
}
