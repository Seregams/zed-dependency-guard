package jsonpos

import "slices"

func (v Value) Lookup(key string) (Value, bool) {
	for _, member := range slices.Backward(v.Members) {
		if member.Key == key {
			return member.Value, true
		}
	}
	return Value{}, false
}
