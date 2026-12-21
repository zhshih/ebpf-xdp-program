/// Online Exponential Weighted Moving Average estimator with robust variance tracking.
///
/// Tracks mean, variance (EWMA of squared deviations), and MAD (mean absolute deviation)
/// simultaneously. Updates are Huber-clipped (k=3) to resist outlier contamination of
/// the baseline, which is critical for accurate anomaly detection.
#[derive(Debug, Clone, Copy)]
pub struct Ewma {
    pub alpha: f64,
    pub mean: f64,
    pub variance: f64,
    pub mad: f64,
    pub samples: u64,
}

#[allow(dead_code)]
impl Ewma {
    const EPSILON: f64 = 1e-9;

    /// Creates a new EWMA with the given smoothing factor.
    ///
    /// `alpha` controls adaptation speed: values in (0, 1], higher = faster.
    /// Typical values: 0.1 (slow/stable) to 0.4 (fast/reactive).
    pub fn new(alpha: f64) -> Self {
        Self {
            alpha,
            mean: 0.0,
            variance: 0.0,
            mad: 0.0,
            samples: 0,
        }
    }

    /// Incorporates a new observation into the running estimates.
    ///
    /// The update is Huber-clipped: deviations beyond `3 * robust_stddev` are clamped,
    /// preventing a single large spike from permanently skewing the baseline mean.
    pub fn update(&mut self, sample: f64) {
        self.samples += 1;

        let prev_mean = self.mean;
        let delta = sample - prev_mean;

        let scale = self.robust_stddev();
        let bounded_delta = huber(delta, scale, 3.0);

        self.mean = prev_mean + self.alpha * bounded_delta;

        self.variance =
            (1.0 - self.alpha) * self.variance + self.alpha * bounded_delta * bounded_delta;

        // Unclipped on purpose: from `mad == variance == 0` the clip window is `EPSILON`,
        // so this is what lets the scale bootstrap.
        let abs_dev = (sample - prev_mean).abs();
        self.mad = (1.0 - self.alpha) * self.mad + self.alpha * abs_dev;
    }

    pub fn mean(&self) -> f64 {
        self.mean
    }

    /// Standard deviation derived from EWMA variance.
    ///
    /// Floor is `EPSILON` to avoid division by zero.
    pub fn stddev(&self) -> f64 {
        libm::sqrt(self.variance).max(Self::EPSILON)
    }

    /// Robust standard deviation: `max(c(α) * MAD, 0.25 * σ, EPSILON)`.
    ///
    /// The MAD-based estimate is more resistant to outliers than pure variance.
    /// `mad` is a mean absolute deviation from the lagging `prev_mean`, whose own EWMA
    /// noise (`Var = α/(2−α)·σ²`) inflates it: for Gaussian input
    /// `E[mad] = √(2/π) · √(2/(2−α)) · σ`, and `c(α) = √(π(2−α)) / 2` inverts that.
    /// Used internally to scale the Huber clipping window.
    pub fn robust_stddev(&self) -> f64 {
        let mad_sigma = libm::sqrt(core::f64::consts::PI * (2.0 - self.alpha)) / 2.0 * self.mad;
        let var_sigma = libm::sqrt(self.variance);
        mad_sigma.max(var_sigma * 0.25).max(Self::EPSILON)
    }
}

fn huber(delta: f64, scale: f64, k: f64) -> f64 {
    let limit = k * scale;
    delta.clamp(-limit, limit)
}

#[cfg(test)]
mod tests {
    use super::*;

    const EPSILON: f64 = 1e-9;

    #[test]
    fn ewma_new_is_zero() {
        let e = Ewma::new(0.4);
        assert_eq!(e.mean, 0.0);
        assert_eq!(e.variance, 0.0);
        assert_eq!(e.mad, 0.0);
        assert_eq!(e.samples, 0);
    }

    #[test]
    fn ewma_single_update_moves_mean() {
        let mut e = Ewma::new(0.4);
        e.update(100.0);
        // After one update from 0, mean should move toward 100
        assert!(e.mean > 0.0, "mean should shift toward sample");
        assert!(e.mean < 100.0, "mean should not jump to sample in one step");
        assert_eq!(e.samples, 1);
    }

    #[test]
    fn ewma_mean_converges() {
        let mut e = Ewma::new(0.4);
        for _ in 0..100 {
            e.update(50.0);
        }
        assert!(
            (e.mean - 50.0).abs() < 0.01,
            "mean should converge to 50.0, got {}",
            e.mean
        );
    }

    #[test]
    fn ewma_stddev_floor() {
        let e = Ewma::new(0.4);
        assert!(e.stddev() >= EPSILON, "stddev must have a floor of EPSILON");
    }

    #[test]
    fn ewma_robust_stddev_floor() {
        let e = Ewma::new(0.4);
        assert!(
            e.robust_stddev() >= EPSILON,
            "robust_stddev must have a floor of EPSILON"
        );
    }

    #[test]
    fn ewma_huber_clips_outlier() {
        let mut e = Ewma::new(0.4);
        // Establish a stable baseline around 1.0
        for _ in 0..100 {
            e.update(1.0);
        }
        let mean_before = e.mean;
        // Inject a massive outlier
        e.update(10_000.0);
        let mean_after = e.mean;
        // Huber clipping should keep the mean from jumping far from 1.0
        assert!(
            (mean_after - mean_before).abs() < 5.0,
            "Huber clipping should resist outlier; mean jumped from {} to {}",
            mean_before,
            mean_after
        );
    }

    #[test]
    fn ewma_variance_increases_with_spread() {
        let mut e_const = Ewma::new(0.4);
        let mut e_spread = Ewma::new(0.4);

        for i in 0..50 {
            e_const.update(10.0);
            e_spread.update(if i % 2 == 0 { 1.0 } else { 100.0 });
        }

        assert!(
            e_spread.variance > e_const.variance,
            "spread input should produce higher variance than constant input"
        );
    }

    /// Deterministic standard-normal samples (xorshift64 + Box–Muller); the crate is
    /// `no_std` with no RNG dependency.
    fn gaussian_samples(seed: u64) -> impl Iterator<Item = f64> {
        let mut state = seed;
        let mut next_unit = move || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            ((state >> 11) as f64 + 0.5) / (1u64 << 53) as f64
        };
        core::iter::from_fn(move || {
            let (u1, u2) = (next_unit(), next_unit());
            Some(libm::sqrt(-2.0 * libm::log(u1)) * libm::cos(2.0 * core::f64::consts::PI * u2))
        })
    }

    #[test]
    fn ewma_robust_stddev_unbiased_for_gaussian_input() {
        const MU: f64 = 1000.0;
        const SIGMA: f64 = 50.0;
        for alpha in [0.1, 0.2, 0.4] {
            let mut e = Ewma::new(alpha);
            let (mut sum, mut n) = (0.0, 0u32);
            for (i, z) in gaussian_samples(0x9E37_79B9_7F4A_7C15)
                .take(100_000)
                .enumerate()
            {
                e.update(MU + SIGMA * z);
                if i >= 1_000 {
                    sum += e.robust_stddev();
                    n += 1;
                }
            }
            let ratio = sum / n as f64 / SIGMA;
            assert!(
                (ratio - 1.0).abs() < 0.05,
                "alpha={alpha}: robust_stddev/σ = {ratio}"
            );
        }
    }
}
