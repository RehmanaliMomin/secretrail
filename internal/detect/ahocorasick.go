package detect

// acMachine is a dense Aho-Corasick automaton over bytes with ASCII
// case-folding built into the transition table, so input never needs to be
// lower-cased (and therefore never copied) before keyword pre-filtering.
type acMachine struct {
	delta []int32   // state*256 + byte -> next state
	out   [][]int32 // state -> keyword ids ending here (fail-link closure)
	kwLen []int     // keyword id -> length
}

func lower(c byte) byte {
	if c >= 'A' && c <= 'Z' {
		return c + ('a' - 'A')
	}
	return c
}

func newACMachine(keywords []string) *acMachine {
	// Build the trie with goto transitions (-1 = none).
	type node struct {
		next [256]int32
		fail int32
		out  []int32
	}
	newNode := func() *node {
		n := &node{}
		for i := range n.next {
			n.next[i] = -1
		}
		return n
	}
	nodes := []*node{newNode()}
	kwLen := make([]int, len(keywords))
	for id, kw := range keywords {
		kwLen[id] = len(kw)
		s := int32(0)
		for i := 0; i < len(kw); i++ {
			c := lower(kw[i])
			if nodes[s].next[c] < 0 {
				nodes = append(nodes, newNode())
				nodes[s].next[c] = int32(len(nodes) - 1)
			}
			s = nodes[s].next[c]
		}
		nodes[s].out = append(nodes[s].out, int32(id))
	}

	// BFS to compute fail links and complete the DFA.
	queue := make([]int32, 0, len(nodes))
	for c := 0; c < 256; c++ {
		if nx := nodes[0].next[c]; nx >= 0 {
			nodes[nx].fail = 0
			queue = append(queue, nx)
		} else {
			nodes[0].next[c] = 0
		}
	}
	for len(queue) > 0 {
		s := queue[0]
		queue = queue[1:]
		f := nodes[s].fail
		nodes[s].out = append(nodes[s].out, nodes[f].out...)
		for c := 0; c < 256; c++ {
			if nx := nodes[s].next[c]; nx >= 0 {
				nodes[nx].fail = nodes[f].next[c]
				queue = append(queue, nx)
			} else {
				nodes[s].next[c] = nodes[f].next[c]
			}
		}
	}

	m := &acMachine{
		delta: make([]int32, len(nodes)*256),
		out:   make([][]int32, len(nodes)),
		kwLen: kwLen,
	}
	for i, n := range nodes {
		for c := 0; c < 256; c++ {
			// Fold upper-case input onto the lower-case transition.
			m.delta[i*256+c] = n.next[lower(byte(c))]
		}
		m.out[i] = n.out
	}
	return m
}

// scan calls fn(keywordID, endOffset) for every keyword occurrence in text.
// endOffset is the index one past the last byte of the keyword.
func (m *acMachine) scan(text []byte, fn func(kw int32, end int)) {
	s := int32(0)
	delta, out := m.delta, m.out
	for i, c := range text {
		s = delta[int(s)<<8|int(c)]
		if o := out[s]; len(o) > 0 {
			for _, kw := range o {
				fn(kw, i+1)
			}
		}
	}
}
