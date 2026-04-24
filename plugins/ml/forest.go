package ml

import (
	"math"
	"math/rand"
	"sync"
)

// ─────────────────────────────────────────────────────────────────────────────
// Isolation Forest — pure Go, no external ML dependencies.
//
// Algorithm (Liu et al. 2008):
//   1. Build `numTrees` isolation trees on a random sub-sample of `sampleSize`
//      observations.
//   2. Score a point by its average path length across all trees; shorter paths
//      → easier to isolate → more anomalous.
//   3. Normalise to [0, 1] using the expected path length c(n).
// ─────────────────────────────────────────────────────────────────────────────

// iNode is a node in an isolation tree.
type iNode struct {
	// Leaf node: no children.
	isLeaf bool
	size   int // number of training samples that reached this leaf

	// Internal node fields.
	featureIdx int
	splitVal   float64
	left       *iNode
	right      *iNode
}

// IsolationForest is a thread-safe ensemble of isolation trees that trains
// incrementally on incoming feature vectors.
type IsolationForest struct {
	numTrees   int
	sampleSize int

	mu      sync.RWMutex
	buffer  [][]float64 // accumulates samples until sampleSize is reached
	trees   []*iNode    // current forest (nil until first full sample set)
	numFeat int         // dimensionality, set on first sample
}

// NewIsolationForest creates a forest with the given tree count and sub-sample size.
func NewIsolationForest(numTrees, sampleSize int) *IsolationForest {
	if numTrees <= 0 {
		numTrees = 100
	}
	if sampleSize <= 0 {
		sampleSize = 256
	}
	return &IsolationForest{
		numTrees:   numTrees,
		sampleSize: sampleSize,
	}
}

// Fit adds one sample to the buffer. When the buffer reaches sampleSize the
// forest is rebuilt in the background (non-blocking for callers).
func (f *IsolationForest) Fit(x []float64) {
	f.mu.Lock()
	if f.numFeat == 0 {
		f.numFeat = len(x)
	}
	f.buffer = append(f.buffer, x)
	rebuild := len(f.buffer) >= f.sampleSize
	var sample [][]float64
	if rebuild {
		sample = f.buffer
		f.buffer = nil
	}
	f.mu.Unlock()

	if rebuild {
		trees := buildForest(sample, f.numTrees, f.sampleSize)
		f.mu.Lock()
		f.trees = trees
		f.mu.Unlock()
	}
}

// Score returns an anomaly score in [0, 1]. Values near 1 indicate anomalies.
// Returns 0.5 (neutral) when the forest has not been trained yet.
func (f *IsolationForest) Score(x []float64) float64 {
	f.mu.RLock()
	trees := f.trees
	n := f.sampleSize
	f.mu.RUnlock()

	if len(trees) == 0 {
		return 0.5
	}

	var totalPath float64
	for _, t := range trees {
		totalPath += pathLength(t, x, 0)
	}
	avgPath := totalPath / float64(len(trees))
	cn := expectedPathLength(n)
	if cn == 0 {
		return 0.5
	}
	// s = 2^(-E[h(x)] / c(n))
	score := math.Pow(2, -avgPath/cn)
	return score
}

// ─────────────────────────────────────────────────────────────────────────────
// Internal helpers
// ─────────────────────────────────────────────────────────────────────────────

func buildForest(data [][]float64, numTrees, sampleSize int) []*iNode {
	maxDepth := int(math.Ceil(math.Log2(float64(sampleSize))))
	trees := make([]*iNode, numTrees)
	for i := range trees {
		sample := subsample(data, sampleSize)
		trees[i] = buildTree(sample, 0, maxDepth)
	}
	return trees
}

func buildTree(data [][]float64, depth, maxDepth int) *iNode {
	if len(data) <= 1 || depth >= maxDepth {
		return &iNode{isLeaf: true, size: len(data)}
	}

	numFeat := len(data[0])
	feat := rand.Intn(numFeat)

	minVal, maxVal := data[0][feat], data[0][feat]
	for _, row := range data[1:] {
		if row[feat] < minVal {
			minVal = row[feat]
		}
		if row[feat] > maxVal {
			maxVal = row[feat]
		}
	}
	if minVal == maxVal {
		return &iNode{isLeaf: true, size: len(data)}
	}

	split := minVal + rand.Float64()*(maxVal-minVal)

	var left, right [][]float64
	for _, row := range data {
		if row[feat] < split {
			left = append(left, row)
		} else {
			right = append(right, row)
		}
	}

	return &iNode{
		featureIdx: feat,
		splitVal:   split,
		left:       buildTree(left, depth+1, maxDepth),
		right:      buildTree(right, depth+1, maxDepth),
	}
}

func pathLength(node *iNode, x []float64, currentDepth float64) float64 {
	if node.isLeaf {
		return currentDepth + expectedPathLength(node.size)
	}
	if x[node.featureIdx] < node.splitVal {
		return pathLength(node.left, x, currentDepth+1)
	}
	return pathLength(node.right, x, currentDepth+1)
}

// expectedPathLength returns c(n): the average path length of an unsuccessful
// binary search tree search over n elements (BST analogue for iForest).
func expectedPathLength(n int) float64 {
	if n <= 1 {
		return 0
	}
	fn := float64(n)
	// c(n) = 2 * H(n-1) - 2*(n-1)/n, where H is the harmonic number
	return 2*harmonicNumber(n-1) - 2*(fn-1)/fn
}

// harmonicNumber approximates H(n) = sum_{k=1}^{n} 1/k using Euler–Mascheroni.
func harmonicNumber(n int) float64 {
	if n <= 0 {
		return 0
	}
	// H(n) ≈ ln(n) + γ + 1/(2n)  (good enough for n ≥ 2)
	const eulerMascheroni = 0.5772156649
	return math.Log(float64(n)) + eulerMascheroni + 1.0/(2*float64(n))
}

// subsample draws min(sampleSize, len(data)) rows without replacement.
func subsample(data [][]float64, sampleSize int) [][]float64 {
	if len(data) <= sampleSize {
		cp := make([][]float64, len(data))
		copy(cp, data)
		return cp
	}
	idx := rand.Perm(len(data))[:sampleSize]
	out := make([][]float64, sampleSize)
	for i, j := range idx {
		out[i] = data[j]
	}
	return out
}
