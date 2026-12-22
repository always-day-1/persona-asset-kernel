package main

// stats.go implements the exact one-sided Clopper-Pearson confidence bounds
// for a binomial proportion. The bounds are computed from the beta
// quantile function via the regularized incomplete beta function (Numerical
// Recipes continued fraction), so the evaluator needs no external statistical
// dependency and the unit tests can pin known anchors.

import (
	"math"
	"strconv"
)

// formatPct renders a fraction (0..1) as a percentage with two decimals.
func formatPct(v float64) string {
	return strconv.FormatFloat(v*100, 'f', 2, 64) + "%"
}

// formatRatio renders a fraction with four decimals.
func formatRatio(v float64) string {
	return strconv.FormatFloat(v, 'f', 4, 64)
}

// logGamma returns log(Gamma(z)) using the Lanczos approximation.
func logGamma(z float64) float64 {
	// Lanczos coefficients for g=7.
	c := []float64{
		0.99999999999980993, 676.5203681218851, -1259.1392167224028,
		771.32342877765313, -176.61502916214059, 12.507343278686905,
		-0.13857109526572012, 9.9843695780195716e-6, 1.5056327351493116e-7,
	}
	if z < 0.5 {
		return math.Log(math.Pi/math.Sin(math.Pi*z)) - logGamma(1-z)
	}
	z -= 1
	x := c[0]
	for i := 1; i < len(c); i++ {
		x += c[i] / (z + float64(i))
	}
	t := z + 7.5
	return 0.5*math.Log(2*math.Pi) + (z+0.5)*math.Log(t) - t + math.Log(x)
}

// betaContinuedFraction evaluates the continued fraction in the incomplete
// beta integral using the Lentz algorithm as adapted from Numerical Recipes.
func betaContinuedFraction(a, b, x float64) float64 {
	const (
		maxIt = 300
		eps   = 3e-14
		fpmin = 1e-300
	)
	qab := a + b
	qap := a + 1
	qam := a - 1

	c := 1.0
	d := 1 - qab*x/qap
	if math.Abs(d) < fpmin {
		d = fpmin
	}
	d = 1 / d
	h := d

	for m := 1; m <= maxIt; m++ {
		m2 := 2 * m
		aa := float64(m) * (b - float64(m)) * x / ((qam + float64(m2)) * (a + float64(m2)))

		d = 1 + aa*d
		if math.Abs(d) < fpmin {
			d = fpmin
		}
		c = 1 + aa/c
		if math.Abs(c) < fpmin {
			c = fpmin
		}
		d = 1 / d
		h *= d * c

		aa = -(a + float64(m)) * (qab + float64(m)) * x /
			((a + float64(m2)) * (qap + float64(m2)))

		d = 1 + aa*d
		if math.Abs(d) < fpmin {
			d = fpmin
		}
		c = 1 + aa/c
		if math.Abs(c) < fpmin {
			c = fpmin
		}
		d = 1 / d
		delta := d * c
		h *= delta
		if math.Abs(delta-1) < eps {
			break
		}
	}
	return h
}

// regularizedBeta returns the regularized incomplete beta function I_x(a,b).
func regularizedBeta(a, b, x float64) float64 {
	if x <= 0 {
		return 0
	}
	if x >= 1 {
		return 1
	}
	lbeta := logGamma(a) + logGamma(b) - logGamma(a+b)
	bt := math.Exp(a*math.Log(x) + b*math.Log1p(-x) - lbeta)
	if x < (a+1)/(a+b+2) {
		return bt * betaContinuedFraction(a, b, x) / a
	}
	return 1 - bt*betaContinuedFraction(b, a, 1-x)/b
}

// betaQuantile returns the p-th quantile of Beta(a,b) by bisection.
func betaQuantile(p, a, b float64) float64 {
	if p <= 0 {
		return 0
	}
	if p >= 1 {
		return 1
	}
	lo, hi := 0.0, 1.0
	for i := 0; i < 120; i++ {
		mid := (lo + hi) / 2
		if regularizedBeta(a, b, mid) < p {
			lo = mid
		} else {
			hi = mid
		}
	}
	return (lo + hi) / 2
}

// cpLowerOneSided returns the one-sided (1-alpha) Clopper-Pearson lower
// bound for a binomial success count k out of n. It is 0 when k==0.
func cpLowerOneSided(k, n int, alpha float64) float64 {
	if n <= 0 || k <= 0 {
		return 0
	}
	if k > n {
		k = n
	}
	return betaQuantile(alpha, float64(k), float64(n-k+1))
}

// cpUpperOneSided returns the one-sided (1-alpha) Clopper-Pearson upper
// bound. It is 1 when k==n.
func cpUpperOneSided(k, n int, alpha float64) float64 {
	if n <= 0 || k >= n {
		return 1
	}
	if k < 0 {
		k = 0
	}
	return betaQuantile(1-alpha, float64(k+1), float64(n-k))
}

// rate returns k/n as a fraction, or nil when the denominator is zero.
func rate(k, n int) *float64 {
	if n <= 0 {
		return nil
	}
	v := float64(k) / float64(n)
	return &v
}

// pct renders a *float64 fraction as a percentage, or n/a when absent.
func pct(v *float64) string {
	if v == nil {
		return "n/a"
	}
	return formatPct(*v)
}
