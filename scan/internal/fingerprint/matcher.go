package fingerprint

// matcher finds every literal of the pack in one pass over a file (Aho-Corasick).
// The scanner used to call bytes.Contains once per rule, which is fast for a few
// dozen rules but grows linearly with the pack; one automaton keeps the cost of a
// file at one pass whatever the number of components, and it also reports where
// each literal occurs, so a rule's regex runs only on the bytes around those
// places instead of over the whole file.
//
// The automaton is a DFA over byte classes: bytes that occur in no literal share
// one class, so the transition table is states × (distinct bytes + 1) entries.

const maxPositions = 10000 // matches recorded per literal (the old per-rule cap)

type matcher struct {
	pats    [][]byte
	classOf [256]uint8
	classes int
	trans   []int32 // state*classes + class -> next state
	outs    [][]int32
}

// newMatcher builds the automaton. Empty patterns are ignored (callers treat a rule
// without a literal as always present).
func newMatcher(pats [][]byte) *matcher {
	m := &matcher{pats: pats}
	var used [256]bool
	for _, p := range pats {
		for _, b := range p {
			used[b] = true
		}
	}
	n := 1
	for b := 0; b < 256; b++ {
		if used[b] {
			m.classOf[b] = uint8(n)
			n++
		}
	}
	if n > 256 { // every byte value used: give up on classes, map identity (class 0 unused)
		for b := 0; b < 256; b++ {
			m.classOf[b] = uint8(b)
		}
		n = 256
	}
	m.classes = n
	// trie
	type node struct {
		next map[uint8]int32
		out  []int32
	}
	nodes := []node{{next: map[uint8]int32{}}}
	for id, p := range pats {
		if len(p) == 0 {
			continue
		}
		s := int32(0)
		for _, b := range p {
			c := m.classOf[b]
			nx, ok := nodes[s].next[c]
			if !ok {
				nx = int32(len(nodes))
				nodes = append(nodes, node{next: map[uint8]int32{}})
				nodes[s].next[c] = nx
			}
			s = nx
		}
		nodes[s].out = append(nodes[s].out, int32(id))
	}
	// breadth-first fail links, filled into a dense table
	m.trans = make([]int32, len(nodes)*n)
	m.outs = make([][]int32, len(nodes))
	fail := make([]int32, len(nodes))
	queue := make([]int32, 0, len(nodes))
	for c := 0; c < n; c++ {
		if nx, ok := nodes[0].next[uint8(c)]; ok {
			m.trans[c] = nx
			queue = append(queue, nx)
		}
	}
	m.outs[0] = nodes[0].out
	for len(queue) > 0 {
		s := queue[0]
		queue = queue[1:]
		m.outs[s] = append(append([]int32(nil), nodes[s].out...), m.outs[fail[s]]...)
		for c := 0; c < n; c++ {
			if nx, ok := nodes[s].next[uint8(c)]; ok {
				fail[nx] = m.trans[int(fail[s])*n+c]
				m.trans[int(s)*n+c] = nx
				queue = append(queue, nx)
			} else {
				m.trans[int(s)*n+c] = m.trans[int(fail[s])*n+c]
			}
		}
	}
	return m
}

// hits is what one pass found: which literals occur, and where (end offsets, for
// the literals whose positions were asked for).
type hits struct {
	present []bool
	ends    [][]int
}

func (h *hits) has(id int) bool { return id >= 0 && h.present[id] }

func (h *hits) any(ids []int) bool {
	for _, id := range ids {
		if h.has(id) {
			return true
		}
	}
	return false
}

// scan runs the automaton over data. wantPos[id] asks for the end offsets of literal id.
func (m *matcher) scan(data []byte, wantPos []bool) *hits {
	h := &hits{present: make([]bool, len(m.pats)), ends: make([][]int, len(m.pats))}
	if m == nil || len(m.pats) == 0 {
		return h
	}
	n := int32(m.classes)
	s := int32(0)
	trans, classOf, outs := m.trans, &m.classOf, m.outs
	for i, b := range data {
		s = trans[s*n+int32(classOf[b])]
		if o := outs[s]; len(o) > 0 {
			for _, id := range o {
				h.present[id] = true
				if wantPos != nil && wantPos[id] && len(h.ends[id]) < maxPositions {
					h.ends[id] = append(h.ends[id], i+1)
				}
			}
		}
	}
	return h
}

// windows turns literal end offsets into merged byte ranges around each occurrence,
// wide enough for the version text a rule's regex reads on either side.
func windows(ends []int, litLen, width, size int) [][2]int {
	var out [][2]int
	for _, e := range ends {
		lo, hi := e-litLen-width, e+width
		if lo < 0 {
			lo = 0
		}
		if hi > size {
			hi = size
		}
		if k := len(out); k > 0 && lo <= out[k-1][1] {
			if hi > out[k-1][1] {
				out[k-1][1] = hi
			}
			continue
		}
		out = append(out, [2]int{lo, hi})
	}
	return out
}
