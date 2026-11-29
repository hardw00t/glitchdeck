package boundedinflate

import (
	"testing"
)

func TestGD248_U7_PartialDeflateIsInconclusive(t *testing.T) {
	const sample = "short block"
	// A fixed Huffman block followed by a flush, without a final block.
	partial := "\x2a\xce\xc8\x2f\x2a\x51\x48\xca\xc9\x4f\xce\x06\x00\x00\x00\xff\xff"
	var d Decoder
	remaining := 1 << 10
	visited := false
	clean := d.Scan(partial, &remaining, 1, true, func(text string, _ int) bool {
		visited = visited || text == sample
		return true
	})
	if clean || !visited {
		t.Fatal("partial stream was not visited and rejected")
	}
}
