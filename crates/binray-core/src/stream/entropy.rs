use crate::report::{EntropyReport, EntropyWindow};

pub const HIGH_ENTROPY_THRESHOLD: f32 = 7.2;

/// Computes Shannon entropy in bits per byte (`0.0..=8.0`) from a byte histogram.
#[must_use]
pub fn shannon_entropy(counts: &[u64; 256], total: u64) -> f32 {
    if total == 0 {
        return 0.0;
    }

    let total_f = total as f64;
    let mut entropy = 0.0_f64;
    for &count in counts {
        if count == 0 {
            continue;
        }
        let p = (count as f64) / total_f;
        entropy -= p * p.log2();
    }

    entropy.clamp(0.0, 8.0) as f32
}

/// Streaming fixed-window and overall Shannon entropy calculator.
pub struct EntropyScanner {
    window_size: usize,
    max_windows: usize,
    overall_counts: [u64; 256],
    overall_total: u64,
    win_counts: [u64; 256],
    win_len: usize,
    win_start_offset: u64,
    windows: Vec<EntropyWindow>,
    high_entropy_windows: usize,
}

impl EntropyScanner {
    #[must_use]
    pub fn new(window_size: usize, max_windows: usize) -> Self {
        Self {
            window_size: window_size.max(1),
            max_windows,
            overall_counts: [0; 256],
            overall_total: 0,
            win_counts: [0; 256],
            win_len: 0,
            win_start_offset: 0,
            windows: Vec::new(),
            high_entropy_windows: 0,
        }
    }

    pub fn feed(&mut self, chunk: &[u8]) {
        for &byte in chunk {
            let idx = usize::from(byte);
            self.overall_counts[idx] += 1;
            self.overall_total += 1;

            self.win_counts[idx] += 1;
            self.win_len += 1;

            if self.win_len == self.window_size {
                self.flush_window();
            }
        }
    }

    #[must_use]
    pub fn finish(mut self) -> EntropyReport {
        if self.win_len > 0 {
            self.flush_window();
        }

        EntropyReport {
            overall: shannon_entropy(&self.overall_counts, self.overall_total),
            window_size: self.window_size,
            windows: self.windows,
            high_entropy_windows: self.high_entropy_windows,
        }
    }

    fn flush_window(&mut self) {
        let entropy = shannon_entropy(&self.win_counts, self.win_len as u64);
        if entropy >= HIGH_ENTROPY_THRESHOLD {
            self.high_entropy_windows += 1;
        }
        if self.max_windows > 0 {
            if self.windows.len() >= self.max_windows && self.max_windows >= 2 {
                self.downsample_windows();
            }
            if self.windows.len() < self.max_windows {
                self.windows.push(EntropyWindow {
                    offset: self.win_start_offset,
                    length: self.win_len,
                    entropy,
                });
            }
        }
        self.win_counts = [0; 256];
        self.win_len = 0;
        self.win_start_offset = self.overall_total;
    }

    fn downsample_windows(&mut self) {
        let mut merged = Vec::with_capacity(self.windows.len().div_ceil(2));
        let mut iter = std::mem::take(&mut self.windows).into_iter();
        while let Some(a) = iter.next() {
            if let Some(b) = iter.next() {
                let total_len = a.length.saturating_add(b.length);
                let avg = if total_len > 0 {
                    (f64::from(a.entropy) * (a.length as f64)
                        + f64::from(b.entropy) * (b.length as f64))
                        / (total_len as f64)
                } else {
                    0.0
                };
                merged.push(EntropyWindow {
                    offset: a.offset,
                    length: total_len,
                    entropy: avg as f32,
                });
            } else {
                merged.push(a);
            }
        }
        self.windows = merged;
    }
}
