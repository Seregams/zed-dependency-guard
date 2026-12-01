package ghsa

type operator string

const (
	operatorAtLeast operator = ">="
	operatorAtMost  operator = "<="
	operatorAbove   operator = ">"
	operatorBelow   operator = "<"
	operatorExactly operator = "="
)
