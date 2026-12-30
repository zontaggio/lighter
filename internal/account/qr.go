package account

import (
	"fmt"
	"strings"
)

// QR draws a text as a QR code in SVG: byte mode, error correction L, up to version 10 (271 bytes).
func QR(text string) string {
	version := 0
	for v := 1; v <= 10; v++ {
		if len(text) <= qrBlocks[v].data()-2-v/10 {
			version = v
			break
		}
	}
	if version == 0 {
		return ""
	}
	best, score := qr{}, -1
	for mask := range 8 { // the standard asks for the mask that is easiest to read
		q := newQR(version, qrData(text, version), mask)
		if s := q.penalty(); score < 0 || s < score {
			best, score = q, s
		}
	}
	n := best.n
	var path strings.Builder
	for y := range n {
		for x := range n {
			if best.dark[y][x] {
				fmt.Fprintf(&path, "M%d %dh1v1h-1z", x+4, y+4)
			}
		}
	}
	return fmt.Sprintf(`<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 %d %d" width="200" height="200" role="img" aria-label="QR code" shape-rendering="crispEdges"><path fill="#fff" d="M0 0h%dv%dH0z"/><path fill="#000" d="%s"/></svg>`, n+8, n+8, n+8, n+8, path.String())
}

// layout is the number of error correction bytes in a block, and how many blocks have how many data bytes.
type layout struct{ ec, n1, d1, n2, d2 int }

func (l layout) data() int { return l.n1*l.d1 + l.n2*l.d2 }

var qrBlocks = [11]layout{{}, {7, 1, 19, 0, 0}, {10, 1, 34, 0, 0}, {15, 1, 55, 0, 0}, {20, 1, 80, 0, 0}, {26, 1, 108, 0, 0},
	{18, 2, 68, 0, 0}, {20, 2, 78, 0, 0}, {24, 2, 97, 0, 0}, {30, 2, 116, 0, 0}, {18, 2, 68, 2, 69}}

// gfMul multiplies in the field of the error correction.
func gfMul(a, b byte) byte {
	var r int
	for i := 7; i >= 0; i-- {
		r = r<<1 ^ (r>>7)*0x11d
		r ^= int(b>>i&1) * int(a)
	}
	return byte(r)
}

func qrData(text string, version int) []byte {
	l := qrBlocks[version]
	var bits []byte
	put := func(v, n int) {
		for i := n - 1; i >= 0; i-- {
			bits = append(bits, byte(v>>i&1))
		}
	}
	put(4, 4)
	if version < 10 {
		put(len(text), 8)
	} else {
		put(len(text), 16)
	}
	for i := range len(text) {
		put(int(text[i]), 8)
	}
	put(0, min(4, l.data()*8-len(bits)))
	put(0, (8-len(bits)%8)%8)
	data := make([]byte, 0, l.data())
	for i := 0; i < len(bits); i += 8 {
		var b byte
		for _, bit := range bits[i : i+8] {
			b = b<<1 | bit
		}
		data = append(data, b)
	}
	for pad := byte(0xec); len(data) < l.data(); pad ^= 0xec ^ 0x11 {
		data = append(data, pad)
	}

	// The generator polynomial, then the remainder of each block.
	gen := make([]byte, l.ec)
	gen[l.ec-1] = 1
	root := byte(1)
	for range l.ec {
		for j := range gen {
			gen[j] = gfMul(gen[j], root)
			if j+1 < len(gen) {
				gen[j] ^= gen[j+1]
			}
		}
		root = gfMul(root, 2)
	}
	var blocks, checks [][]byte
	for i := range l.n1 + l.n2 {
		size := l.d1
		if i >= l.n1 {
			size = l.d2
		}
		block := data[:size]
		data = data[size:]
		rest := make([]byte, l.ec)
		for _, b := range block {
			f := b ^ rest[0]
			copy(rest, rest[1:])
			rest[l.ec-1] = 0
			for j := range rest {
				rest[j] ^= gfMul(gen[j], f)
			}
		}
		blocks, checks = append(blocks, block), append(checks, rest)
	}
	var out []byte
	for i := range max(l.d1, l.d2) {
		for _, b := range blocks {
			if i < len(b) {
				out = append(out, b[i])
			}
		}
	}
	for i := range l.ec {
		for _, c := range checks {
			out = append(out, c[i])
		}
	}
	return out
}

type qr struct {
	n           int
	dark, fixed [][]bool
}

func newQR(version int, data []byte, mask int) qr {
	n := 17 + 4*version
	q := qr{n: n, dark: make([][]bool, n), fixed: make([][]bool, n)}
	for i := range n {
		q.dark[i], q.fixed[i] = make([]bool, n), make([]bool, n)
	}
	set := func(x, y int, dark bool) {
		if x >= 0 && y >= 0 && x < n && y < n {
			q.dark[y][x], q.fixed[y][x] = dark, true
		}
	}
	for i := range n {
		set(i, 6, i%2 == 0)
		set(6, i, i%2 == 0)
	}
	ring := func(cx, cy, r int) { // squares around a center, light at distance 2 and 4
		for y := -r; y <= r; y++ {
			for x := -r; x <= r; x++ {
				d := max(x, -x, y, -y)
				set(cx+x, cy+y, d != 4 && (d != 2 || r == 2) && (d != 1 || r == 4))
			}
		}
	}
	for _, c := range [][2]int{{3, 3}, {n - 4, 3}, {3, n - 4}} {
		ring(c[0], c[1], 4)
	}
	if version > 1 {
		at := []int{6, n - 7}
		if version > 6 {
			at = []int{6, (n - 1) / 2, n - 7}
		}
		for i, x := range at {
			for j, y := range at {
				if last := len(at) - 1; i == 0 && j == 0 || i == 0 && j == last || i == last && j == 0 {
					continue
				}
				ring(x, y, 2)
			}
		}
	}
	if version > 6 {
		rest := version
		for range 12 {
			rest = rest<<1 ^ (rest>>11)*0x1f25
		}
		bits := version<<12 | rest
		for i := range 18 {
			set(n-11+i%3, i/3, bits>>i&1 == 1)
			set(i/3, n-11+i%3, bits>>i&1 == 1)
		}
	}
	format := 1<<3 | mask // level L is 01
	rest := format
	for range 10 {
		rest = rest<<1 ^ (rest>>9)*0x537
	}
	bits := (format<<10 | rest) ^ 0x5412
	for i := range 15 {
		dark := bits>>i&1 == 1
		switch {
		case i < 6:
			set(8, i, dark)
		case i < 8:
			set(8, i+1, dark)
		case i == 8:
			set(7, 8, dark)
		default:
			set(14-i, 8, dark)
		}
		if i < 8 {
			set(n-1-i, 8, dark)
		} else {
			set(8, n-15+i, dark)
		}
	}
	set(8, n-8, true)

	i := 0
	for right := n - 1; right > 0; right -= 2 {
		if right == 6 {
			right = 5
		}
		for v := range n {
			y := v
			if (right+1)&2 == 0 {
				y = n - 1 - v
			}
			for _, x := range []int{right, right - 1} {
				if q.fixed[y][x] {
					continue
				}
				dark := i < len(data)*8 && data[i/8]>>(7-i%8)&1 == 1
				i++
				q.dark[y][x] = dark != masked(mask, x, y)
			}
		}
	}
	return q
}

func masked(mask, x, y int) bool {
	switch mask {
	case 0:
		return (x+y)%2 == 0
	case 1:
		return y%2 == 0
	case 2:
		return x%3 == 0
	case 3:
		return (x+y)%3 == 0
	case 4:
		return (x/3+y/2)%2 == 0
	case 5:
		return x*y%2+x*y%3 == 0
	case 6:
		return (x*y%2+x*y%3)%2 == 0
	}
	return ((x+y)%2+x*y%3)%2 == 0
}

// penalty counts long runs and full squares of one color, and an uneven balance.
func (q qr) penalty() int {
	total, dark := 0, 0
	for a := range q.n {
		for _, at := range []func(int) bool{func(i int) bool { return q.dark[a][i] }, func(i int) bool { return q.dark[i][a] }} {
			run := 0
			for i := range q.n {
				if i > 0 && at(i) == at(i-1) {
					if run++; run == 5 {
						total += 3
					} else if run > 5 {
						total++
					}
				} else {
					run = 1
				}
			}
		}
		for b := range q.n {
			if q.dark[a][b] {
				dark++
			}
			if a > 0 && b > 0 && q.dark[a][b] == q.dark[a-1][b] && q.dark[a][b] == q.dark[a][b-1] && q.dark[a][b] == q.dark[a-1][b-1] {
				total += 3
			}
		}
	}
	off := dark*20 - q.n*q.n*10
	return total + max(off, -off)/(q.n*q.n)*10
}
