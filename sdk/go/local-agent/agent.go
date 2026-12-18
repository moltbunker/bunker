package main

func handle(route, input, reply []byte) int {
	if len(input) > len(reply) {
		return -1
	}
	for i, b := range input {
		if b >= 'a' && b <= 'z' {
			b -= 'a' - 'A'
		}
		reply[i] = b
	}
	return len(input)
}
