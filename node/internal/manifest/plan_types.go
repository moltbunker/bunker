// Package manifest normalizes author input into a closed deployment profile.
// Integer CBOR keys are stable wire IDs scoped to the containing record.
// The JSON projection encodes all integer fields as decimal strings.
package manifest

type Plan struct {
	API       string    `json:"api" cbor:"1,keyasint"`
	Name      string    `json:"name" cbor:"2,keyasint"`
	Interface string    `json:"interface" cbor:"3,keyasint"`
	Build     Build     `json:"build" cbor:"4,keyasint"`
	Network   Network   `json:"network" cbor:"5,keyasint"`
	Service   Service   `json:"service" cbor:"6,keyasint"`
	Placement Placement `json:"placement" cbor:"7,keyasint"`
	Offline   Offline   `json:"offline" cbor:"8,keyasint"`
	Author    Author    `json:"author" cbor:"9,keyasint"`
}

type Build struct {
	Source         string   `json:"source" cbor:"1,keyasint"`
	Recipe         string   `json:"recipe" cbor:"2,keyasint"`
	Visibility     string   `json:"visibility" cbor:"3,keyasint"`
	Artifact       string   `json:"artifact" cbor:"4,keyasint"`
	RequiredChecks []string `json:"required_checks" cbor:"5,keyasint"`
}

type Network struct {
	Alias        string   `json:"alias" cbor:"1,keyasint"`
	Membership   string   `json:"membership" cbor:"2,keyasint"`
	Protocol     string   `json:"protocol" cbor:"3,keyasint"`
	PublicRoutes []string `json:"public_routes" cbor:"4,keyasint"`
	HTTPS        string   `json:"https" cbor:"5,keyasint"`
}

type Service struct {
	Role         string   `json:"role" cbor:"1,keyasint"`
	Input        string   `json:"input" cbor:"2,keyasint"`
	Capabilities []string `json:"capabilities" cbor:"3,keyasint"`
	Limits       Limits   `json:"limits" cbor:"4,keyasint"`
}

type Limits struct {
	InputBytes      uint32 `json:"input_bytes,string" cbor:"1,keyasint"`
	StateBytes      uint32 `json:"state_bytes,string" cbor:"2,keyasint"`
	ReplyBytes      uint32 `json:"reply_bytes,string" cbor:"3,keyasint"`
	EffectsPerEvent uint32 `json:"effects_per_event,string" cbor:"4,keyasint"`
	WasmMemoryBytes uint64 `json:"wasm_memory_bytes,string" cbor:"5,keyasint"`
	FuelPerEvent    uint64 `json:"fuel_per_event,string" cbor:"6,keyasint"`
	WallMS          uint32 `json:"wall_ms,string" cbor:"7,keyasint"`
	ParallelEvents  uint32 `json:"parallel_events,string" cbor:"8,keyasint"`
}

type Placement struct {
	DesiredInstances    uint32 `json:"desired_instances,string" cbor:"1,keyasint"`
	LocalIfAvailable    uint32 `json:"local_if_available,string" cbor:"2,keyasint"`
	RemoteIfAvailable   uint32 `json:"remote_if_available,string" cbor:"3,keyasint"`
	MinimumReady        uint32 `json:"minimum_ready,string" cbor:"4,keyasint"`
	RemoteStorageCopies uint32 `json:"remote_storage_copies,string" cbor:"5,keyasint"`
	ProviderClass       string `json:"provider_class" cbor:"6,keyasint"`
	DurationSeconds     uint64 `json:"duration_seconds,string" cbor:"7,keyasint"`
	MaxSpendMicrounits  uint64 `json:"max_spend_microunits,string" cbor:"8,keyasint"`
}

type Offline struct {
	PublicQueries      string `json:"public_queries" cbor:"1,keyasint"`
	PrivateSubmissions string `json:"private_submissions" cbor:"2,keyasint"`
	PrivateProcessing  string `json:"private_processing" cbor:"3,keyasint"`
	PrivilegedChanges  string `json:"privileged_changes" cbor:"4,keyasint"`
	AfterExpiry        string `json:"after_expiry" cbor:"5,keyasint"`
}

type Author struct {
	Policy                   string   `json:"policy" cbor:"1,keyasint"`
	RequestableEffects       []string `json:"requestable_effects" cbor:"2,keyasint"`
	PublishTarget            string   `json:"publish_target" cbor:"3,keyasint"`
	MaxBuildsPerRevision     uint32   `json:"max_builds_per_revision,string" cbor:"4,keyasint"`
	Approval                 string   `json:"approval" cbor:"5,keyasint"`
	ChangesRequiringNewGrant []string `json:"changes_requiring_new_grant" cbor:"6,keyasint"`
}
