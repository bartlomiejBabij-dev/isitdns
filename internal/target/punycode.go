package target

import (
	"fmt"
	"math"
	"strings"
	"unicode"
	"unicode/utf8"
)

// Punycode parameters from RFC 3492, section 5.
const (
	pBase        = 36
	pTMin        = 1
	pTMax        = 26
	pSkew        = 38
	pDamp        = 700
	pInitialBias = 72
	pInitialN    = 128
)

// toASCII converts an internationalized hostname (żółw.pl) to the form used in
// DNS (xn--w-uga1v8h.pl).
func toASCII(host string) (string, error) {
	if !utf8.ValidString(host) {
		return "", fmt.Errorf("%q is not valid text", host)
	}
	host = strings.ToLower(strings.NewReplacer("。", ".", "．", ".", "｡", ".").Replace(host))
	labels := strings.Split(host, ".")
	for i, label := range labels {
		if isASCII(label) {
			continue
		}
		for _, r := range label {
			if unicode.IsSpace(r) || unicode.IsControl(r) || unicode.IsPunct(r) && r != '-' && r != '·' {
				return "", fmt.Errorf("%q is not a hostname: it contains %q", host, r)
			}
		}
		encoded, err := punycode(label)
		if err != nil {
			return "", err
		}
		labels[i] = "xn--" + encoded
	}
	return strings.Join(labels, "."), nil
}

func isASCII(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] >= utf8.RuneSelf {
			return false
		}
	}
	return true
}

// punycode implements the encoder of RFC 3492, section 6.3.
func punycode(label string) (string, error) {
	runes := []rune(label)
	var out []byte
	for _, r := range runes {
		if r < pInitialN {
			out = append(out, byte(r))
		}
	}
	basic := len(out)
	handled := basic
	if basic > 0 {
		out = append(out, '-')
	}

	n, delta, bias := rune(pInitialN), 0, pInitialBias
	for handled < len(runes) {
		next := rune(math.MaxInt32)
		for _, r := range runes {
			if r >= n && r < next {
				next = r
			}
		}
		if int(next-n) > (math.MaxInt32-delta)/(handled+1) {
			return "", fmt.Errorf("%q is too long for a hostname", label)
		}
		delta += int(next-n) * (handled + 1)
		n = next
		for _, r := range runes {
			if r < n {
				delta++
			}
			if r != n {
				continue
			}
			q := delta
			for k := pBase; ; k += pBase {
				t := min(max(k-bias, pTMin), pTMax)
				if q < t {
					break
				}
				out = append(out, punyDigit(t+(q-t)%(pBase-t)))
				q = (q - t) / (pBase - t)
			}
			out = append(out, punyDigit(q))
			bias = adapt(delta, handled+1, handled == basic)
			delta = 0
			handled++
		}
		delta++
		n++
	}
	return string(out), nil
}

func adapt(delta, points int, first bool) int {
	if first {
		delta /= pDamp
	} else {
		delta /= 2
	}
	delta += delta / points
	k := 0
	for delta > ((pBase-pTMin)*pTMax)/2 {
		delta /= pBase - pTMin
		k += pBase
	}
	return k + (pBase-pTMin+1)*delta/(delta+pSkew)
}

func punyDigit(d int) byte {
	if d < 26 {
		return byte('a' + d)
	}
	return byte('0' + d - 26)
}
