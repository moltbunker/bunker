package manifest

import "slices"

// PaperProfile matches the single public service supported by the isolated
// validator. Preview accepts a wider range of plans. This grants no authority.
func (p Plan) PaperProfile() bool {
	return p.Validate() == nil && p.Name == "paper-index" && p.Build.Source == "./paper-index" &&
		p.Service.Limits == (Limits{
			InputBytes: 262144, ReplyBytes: 65536, WasmMemoryBytes: 64 << 20,
			FuelPerEvent: 10_000_000, WallMS: 1000, ParallelEvents: 2,
		}) && slices.Equal(p.Network.PublicRoutes, []string{"search", "document"})
}
