package pad

import (
	"crypto/sha3"
	"fmt"
	"io"
	"math"
)

// SP 800-90B health tests on raw 8-bit samples, assuming only 1 bit of min-entropy per byte: a stuck or badly biased source
// stops generation, a healthy one passes each test with probability 1 - 2^-20
const (
	assumedH  = 1.0
	alphaExp  = 20
	aptWindow = 512
	rawPerKey = 2 * KeyBytes // 2:1 conditioning: 512 raw bits for every 256-bit key
)

type health struct {
	rctCut, aptCut int
	last           byte
	run            int
	aptA           byte
	aptN, aptB     int
}

func newHealth() *health {
	return &health{
		rctCut: 1 + int(math.Ceil(alphaExp/assumedH)),
		aptCut: 1 + critBinom(aptWindow, math.Pow(2, -assumedH), 1-math.Pow(2, -alphaExp)),
	}
}

// feed runs repetition count test (90B 4.4.1) and adaptive proportion test (90B 4.4.2) on every raw byte
func (h *health) feed(b []byte) error {
	for _, x := range b {
		if h.run > 0 && x == h.last {
			h.run++
			if h.run >= h.rctCut {
				return fmt.Errorf("pad: noise source failed repetition count test (%d identical bytes in a row): not generating", h.run)
			}
		} else {
			h.last, h.run = x, 1
		}
		if h.aptN == 0 {
			h.aptA, h.aptB = x, 1
		} else if x == h.aptA {
			h.aptB++
			if h.aptB >= h.aptCut {
				return fmt.Errorf("pad: noise source failed adaptive proportion test (%d of %d bytes equal): not generating", h.aptB, aptWindow)
			}
		}
		if h.aptN++; h.aptN == aptWindow {
			h.aptN = 0
		}
	}
	return nil
}

// critBinom is smallest k with P(X <= k) >= q for X binomial(n, p)
func critBinom(n int, p, q float64) int {
	lg := func(x float64) float64 { v, _ := math.Lgamma(x); return v }
	cdf := 0.0
	for k := 0; k <= n; k++ {
		cdf += math.Exp(lg(float64(n+1)) - lg(float64(k+1)) - lg(float64(n-k+1)) + float64(k)*math.Log(p) + float64(n-k)*math.Log1p(-p))
		if cdf >= q {
			return k
		}
	}
	return n
}

// GenOptions: Raw is a physical noise source such as /dev/hwrng, Mix kernel's generator; Progress sees keys done so far
type GenOptions struct {
	Raw, Mix      io.Reader
	Keys          uint64
	Master, Slave string
	Progress      func(done, total uint64)
}

// Generate writes a pad to w: each key is SHA3-256 of 64 health-tested raw bytes XOR 32 bytes from Mix, so a key is at least
// as random as better of two sources
func Generate(w io.Writer, o GenOptions) (Header, error) {
	h := Header{Keys: o.Keys, Master: o.Master, Slave: o.Slave}
	if _, err := io.ReadFull(o.Mix, h.ID[:]); err != nil {
		return h, err
	}
	hb, err := h.marshal()
	if err != nil {
		return h, err
	}
	if _, err := w.Write(hb); err != nil {
		return h, err
	}
	hl := newHealth()
	const batch = 1024
	raw := make([]byte, batch*rawPerKey)
	mix := make([]byte, batch*KeyBytes)
	out := make([]byte, batch*KeyBytes)
	defer func() { clear(raw); clear(mix); clear(out) }()
	for done := uint64(0); done < o.Keys; {
		n := min(uint64(batch), o.Keys-done)
		if _, err := io.ReadFull(o.Raw, raw[:n*rawPerKey]); err != nil {
			return h, fmt.Errorf("pad: reading noise source: %w", err)
		}
		if err := hl.feed(raw[:n*rawPerKey]); err != nil {
			return h, err
		}
		if _, err := io.ReadFull(o.Mix, mix[:n*KeyBytes]); err != nil {
			return h, err
		}
		for k := uint64(0); k < n; k++ {
			d := sha3.Sum256(raw[k*rawPerKey : (k+1)*rawPerKey])
			for j := uint64(0); j < KeyBytes; j++ {
				out[k*KeyBytes+j] = d[j] ^ mix[k*KeyBytes+j]
			}
			clear(d[:])
		}
		if _, err := w.Write(out[:n*KeyBytes]); err != nil {
			return h, err
		}
		done += n
		if o.Progress != nil {
			o.Progress(done, o.Keys)
		}
	}
	return h, nil
}
