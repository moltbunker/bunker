package recovery

// Link contains the reviewed pin, owner approval and encrypted object for
// one revision. The trusted head digest must arrive independently.
type Link struct {
	Pin      Pin
	Approval []byte
	Object   Object
}
