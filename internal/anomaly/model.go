package anomaly

import (
	"math"
	"sync"
)

// ─────────────────────────────────────────────
// EWMA  (Exponentially Weighted Moving Average)
// ─────────────────────────────────────────────

// EWMA tracks a smoothed estimate of a stream of float64 values.
// New values are weighted by alpha; the existing average by (1-alpha).
//
//   alpha ≈ 0.1  → slow adaptation, stable baseline
//   alpha ≈ 0.5  → moderate reactivity
//   alpha ≈ 0.9  → fast adaptation, follows bursts closely
//
// Thread-safe.
type EWMA struct {
	alpha float64
	value float64
	init  bool
	mu    sync.Mutex
}

// NewEWMA creates an EWMA with the given smoothing factor.
func NewEWMA(alpha float64) *EWMA {
	return &EWMA{alpha: alpha}
}

// Update incorporates a new observation.
func (e *EWMA) Update(x float64) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if !e.init {
		e.value = x
		e.init = true
		return
	}
	e.value = e.alpha*x + (1-e.alpha)*e.value
}

// Value returns the current smoothed estimate.
func (e *EWMA) Value() float64 {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.value
}

// ─────────────────────────────────────────────
// RunningStats — Welford's online algorithm
// ─────────────────────────────────────────────

// RunningStats maintains an incremental mean and variance using Welford's method.
// This avoids catastrophic cancellation and does not require storing past values.
//
// Algorithm:
//   n++
//   delta  = x − mean
//   mean  += delta / n
//   delta2 = x − mean
//   M2    += delta × delta2
//
//   Variance = M2 / (n−1)   (sample variance, Bessel-corrected)
//
// Thread-safe.
type RunningStats struct {
	n    int64
	mean float64
	M2   float64
	mu   sync.Mutex
}

// Update adds a new data point.
func (rs *RunningStats) Update(x float64) {
	rs.mu.Lock()
	defer rs.mu.Unlock()

	rs.n++
	delta := x - rs.mean
	rs.mean += delta / float64(rs.n)
	delta2 := x - rs.mean
	rs.M2 += delta * delta2
}

// Mean returns the running sample mean.
func (rs *RunningStats) Mean() float64 {
	rs.mu.Lock()
	defer rs.mu.Unlock()
	return rs.mean
}

// Variance returns the sample variance (Bessel-corrected).
func (rs *RunningStats) Variance() float64 {
	rs.mu.Lock()
	defer rs.mu.Unlock()
	if rs.n < 2 {
		return 0
	}
	return rs.M2 / float64(rs.n-1)
}

// StdDev returns the sample standard deviation.
func (rs *RunningStats) StdDev() float64 {
	return math.Sqrt(rs.Variance())
}

// ZScore returns how many standard deviations x is from the mean.
// Returns 0 when there is insufficient data (n < 2).
func (rs *RunningStats) ZScore(x float64) float64 {
	rs.mu.Lock()
	defer rs.mu.Unlock()
	if rs.n < 2 {
		return 0
	}
	stddev := math.Sqrt(rs.M2 / float64(rs.n-1))
	if stddev < 1e-9 {
		return 0
	}
	return (x - rs.mean) / stddev
}

// N returns the number of observations so far.
func (rs *RunningStats) N() int64 {
	rs.mu.Lock()
	defer rs.mu.Unlock()
	return rs.n
}

// ─────────────────────────────────────────────
// IsolationScore — lightweight anomaly scoring
// ─────────────────────────────────────────────

// IsolationScore converts multiple per-feature Z-scores into a single
// composite anomaly score in [0, 100].
//
// Logic:
//  1. Clamp each Z-score to [0, maxZ].
//  2. Normalise to [0, 1].
//  3. Combine with per-feature weights.
//  4. Scale to [0, 100].
//
// This is NOT a full Isolation Forest (which requires training data and tree
// ensembles), but it approximates the output range and interpretation in an
// online, training-free fashion.
func IsolationScore(features map[string]float64, weights map[string]float64, maxZ float64) float64 {
	var weightedSum, totalWeight float64

	for feature, z := range features {
		w, ok := weights[feature]
		if !ok {
			w = 1.0
		}
		// Clamp and normalise.
		z = math.Abs(z)
		if z > maxZ {
			z = maxZ
		}
		normalised := z / maxZ
		weightedSum += normalised * w
		totalWeight += w
	}

	if totalWeight == 0 {
		return 0
	}

	return (weightedSum / totalWeight) * 100
}

// ─────────────────────────────────────────────
// ExponentialGrowthDetector
// ─────────────────────────────────────────────

// ExponentialGrowthDetector tracks request counts across two consecutive
// time windows and computes the growth ratio. A ratio >= threshold indicates
// a DDoS precursor.
type ExponentialGrowthDetector struct {
	prevCount  int64
	currCount  int64
	generation int64
	mu         sync.Mutex
}

// Increment adds one request to the current window.
func (eg *ExponentialGrowthDetector) Increment() {
	eg.mu.Lock()
	eg.currCount++
	eg.mu.Unlock()
}

// Rotate moves curr → prev and resets curr. Call this at the end of each window.
func (eg *ExponentialGrowthDetector) Rotate() {
	eg.mu.Lock()
	eg.prevCount = eg.currCount
	eg.currCount = 0
	eg.generation++
	eg.mu.Unlock()
}

// GrowthRatio returns currCount/prevCount. Returns 1.0 if prev is 0 (no history).
func (eg *ExponentialGrowthDetector) GrowthRatio() float64 {
	eg.mu.Lock()
	defer eg.mu.Unlock()
	if eg.prevCount == 0 {
		return 1.0
	}
	return float64(eg.currCount) / float64(eg.prevCount)
}
