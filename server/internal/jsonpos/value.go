package jsonpos

import "slices"

// Lookup returns the value of the last member named key, as JSON.parse and json_decode keep the last
// duplicate.
func (v Value) Lookup(key string) (Value, bool) {
	for _, member := range slices.Backward(v.Members) {
		if member.Key == key {
			return member.Value, true
		}
	}
	return Value{}, false
}
