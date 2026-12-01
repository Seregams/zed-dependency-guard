package textpos

type Mapper struct {
	text       string
	encoding   Encoding
	lineStarts []int
}

type Position struct {
	Line      int
	Character int
}
