package redaction

// Reference n-gram implementations kept as differential test oracles for the
// streaming/chunked index builders (route-12 D06, red line 3). Production
// indexing uses ngramWindowHasher, codeDualChunkHasher and addNgramsStream.

func addNgrams(tokens []string, width, minJoined int, set *hashSet) {
	addNgramsWeighted(tokens, width, minJoined, set, func(t string) int { return len(t) })
}

func addCodeNgrams(tokens []string, width, minJoined int, set *hashSet) {
	addNgramsWeighted(tokens, width, minJoined, set, tokenCodeWeight)
}

func addNgramsWeighted(tokens []string, width, minJoined int, set *hashSet, weight func(string) int) {
	if len(tokens) < width {
		return
	}
	total := 0
	for _, t := range tokens[:width] {
		total += weight(t)
	}
	for i := 0; ; i++ {
		if total >= minJoined {
			set.add(ngramHash(tokens[i : i+width]))
		}
		if i+width >= len(tokens) {
			return
		}
		total += weight(tokens[i+width]) - weight(tokens[i])
	}
}

func addCodeNgramsStream(s string, width, minJoined int, set *hashSet) {
	addNgramsStream(s, width, minJoined, set, tokenCodeWeight)
}

func addCodeNgramsChunks(chunks []string, width, minJoined int, set *hashSet) {
	var h codeDualChunkHasher
	h.scan(chunks, width, minJoined, set, nil)
}

func addCodeNgramsDualChunks(chunks []string, width, minJoined int, set *hashSet, anchor *hashSet) {
	var h codeDualChunkHasher
	h.scan(chunks, width, minJoined, set, anchor)
}

func allIgnorable(lines []string) bool {
	for _, l := range lines {
		if !isIgnorableCodeLine(l) {
			return false
		}
	}
	return true
}
