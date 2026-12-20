package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"time"

	"github.com/spf13/cobra"

	"bunker.local/node/internal/api"
	"bunker.local/node/internal/identity"
	"bunker.local/node/internal/identity/peer"
	"bunker.local/node/internal/monitor"
	"bunker.local/node/internal/observe"
	"bunker.local/node/internal/p2p/loopback"
	"bunker.local/node/internal/profile"
	worker "bunker.local/node/internal/runtime"
	"bunker.local/node/internal/runtime/paper"
	"bunker.local/node/internal/scheduler"
	"bunker.local/node/internal/settings"
	"bunker.local/node/internal/settlement"
	"bunker.local/node/internal/storage"
	"bunker.local/node/internal/workflow"
)

const startupLimit = 10 * time.Second

var (
	errSandbox             = errors.New("sandbox check unavailable")
	errProfile             = errors.New("profile unavailable")
	errStorage             = errors.New("state unavailable")
	errIdentity            = errors.New("identity unavailable")
	errWorkflow            = errors.New("private workflow unavailable")
	errShutdown            = errors.New("shutdown failed")
	errPaper               = errors.New("local paper service unavailable")
	errDesktopAvailability = errors.New("desktop availability requires a reader or standby")
)

func failureReason(err error) string {
	switch {
	case errors.Is(err, errSandbox):
		return "sandbox_unavailable"
	case errors.Is(err, errWatchDelivery):
		return "watch_delivery_uncertain"
	case errors.Is(err, errWatchArgs):
		return "invalid_watch_arguments"
	case errors.Is(err, errShutdown):
		return "shutdown_failed"
	case errors.Is(err, profile.ErrLocked):
		return "profile_locked"
	case errors.Is(err, errProfile):
		return "invalid_profile"
	case errors.Is(err, context.DeadlineExceeded):
		return "startup_timeout"
	case errors.Is(err, context.Canceled):
		return "startup_cancelled"
	case errors.Is(err, errMailbox):
		return "mailbox_unavailable"
	case errors.Is(err, errStorage):
		return "storage_unavailable"
	case errors.Is(err, errIdentity):
		return "identity_unavailable"
	case errors.Is(err, errWorkflow):
		return "workflow_unavailable"
	case errors.Is(err, errTransport):
		return "transport_unavailable"
	case errors.Is(err, api.ErrLocal):
		return "control_unavailable"
	case errors.Is(err, errWasmSandbox):
		return "sandbox_unavailable"
	case errors.Is(err, errWasmProfile):
		return "wasm_release_rejected"
	case errors.Is(err, errWasmReplica):
		return "wasm_replica_unavailable"
	case errors.Is(err, errPaper):
		return "paper_unavailable"
	case errors.Is(err, errUpdate):
		return "update_rejected"
	case errors.Is(err, errCheckTelemetry):
		return "provider_telemetry_unavailable"
	case errors.Is(err, errCheckCapacity):
		return "provider_capacity_unavailable"
	case errors.Is(err, errCheckOutput):
		return "output_unavailable"
	case errors.Is(err, errReader):
		return "reader_unavailable"
	case errors.Is(err, errDesktopAvailability):
		return "desktop_availability_requires_reader_or_standby"
	case errors.Is(err, errResumeProvider):
		return "provider_resume_unavailable"
	case errors.Is(err, errStageProvider):
		return "provider_stage_unavailable"
	case errors.Is(err, errPrefetchArgs):
		return "invalid_staging_arguments"
	case errors.Is(err, errPrefetch):
		return "staging_decision_unavailable"
	case errors.Is(err, errPrefetchOutcome):
		return "staging_release_uncertain"
	case errors.Is(err, errRequester):
		return "requester_unavailable"
	default:
		return "invalid_command"
	}
}

func runCommand() *cobra.Command {
	var dir string
	var options runOptions
	cmd := &cobra.Command{
		Use: "run", Short: "Run one foreground daemon for a private profile",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if cmd.Flags().Changed("paper-worker-sha256") && options.paperPin == "" {
				return errPaper
			}
			log := slog.New(slog.NewJSONHandler(cmd.OutOrStdout(), nil))
			ctx := cmd.Context()
			if options.wasm.managed {
				if f, err := os.Stdin.Stat(); err != nil || f.Mode()&os.ModeNamedPipe == 0 {
					return errWasmProfile
				}
				linked, cancel := context.WithCancel(ctx)
				defer cancel()
				go func() {
					var b [1]byte
					_, _ = os.Stdin.Read(b[:])
					cancel()
				}()
				ctx = linked
			}
			return run(ctx, dir, log, options)
		},
	}
	cmd.Flags().StringVar(&dir, "profile", "", "Absolute path to the private profile directory (required)")
	cmd.Flags().BoolVar(&options.trace, "trace", false, "Keep a record of every step in the profile's logs folder, not only the failed and slow ones")
	cmd.Flags().Func("metrics", "Answer GET /metrics with this node's counts at a loopback ADDRESS:PORT", func(addr string) error {
		at, err := netip.ParseAddrPort(addr)
		if err != nil || !at.Addr().IsLoopback() || at.Port() == 0 || options.metrics != "" {
			return observe.ErrMetrics
		}
		options.metrics = at.String()
		return nil
	})
	options.peerOptions.flags(cmd)
	options.wasm.flags(cmd)
	options.mailbox.flags(cmd)
	options.reader.flags(cmd)
	options.resume.flags(cmd)
	options.stage.flags(cmd)
	options.requester.flags(cmd)
	cmd.Flags().Func("activate-staged", "Approve the exact staged lease ID for the signed --resume-* schedule", func(id string) error {
		if id == "" || len(id) > 128 || options.activate != "" {
			return errResumeProvider
		}
		options.activate = id
		return nil
	})
	cmd.Flags().StringVar(&options.owner, "owner", "", "Trusted owner public key for registering plan approvals")
	cmd.Flags().StringVar(&options.authorityNetwork, "owner-network", "", "Network for the owner's plan approvals")
	cmd.Flags().Func("workflow-sha256", "Enable the owner's local workflow connectors with a trusted enrollment SHA-256", func(value string) error {
		if options.workflowPin != ([32]byte{}) || !readerDigest(value, &options.workflowPin) {
			return errWorkflow
		}
		return nil
	})
	cmd.Flags().BoolVar(&options.desktopLifecycle, "desktop-lifecycle", false, "Authorize separate desktop credentials for lifecycle operations, including deployments and sponsored local EVM payments")
	cmd.Flags().BoolVar(&options.desktopReview, "desktop-review", false, "Share agent release history, grant status, queue totals and node health with the paired desktop for this boot")
	cmd.Flags().StringVar(&options.storageConfig, "storage-config", "", "Use this private storage configuration on the owner device")
	cmd.Flags().BoolVar(&options.hostAgents, "host-agents", false, "Give room to clones of agents that the invited computers deploy. Needs --agents, --network wasm, --reach network and one --listen")
	cmd.Flags().BoolVar(&options.agents, "agents", false, "Run signed agents on this node and bring back the ones left running")
	cmd.Flags().StringVar(&options.localEVM, "local-evm", "", "Require local BUNKER escrow for agent placements using a pinned disposable Anvil manifest")
	cmd.Flags().StringArrayVar(&options.localCheckers, "local-evm-checker", nil, "Invite a watcher to new paid placements until removal. Supply three distinct peer public keys in lowercase hex with --local-evm")
	cmd.Flags().BoolVar(&options.desktopLaunch, "desktop-launch", false, "Share this requester's public launch status with the paired desktop for this boot")
	cmd.Flags().BoolVar(&options.desktopAvailability, "desktop-availability", false, "Share local reader or standby observations with the paired desktop for this boot")
	cmd.Flags().StringVar(&options.paperPin, "paper-worker-sha256", "", "Enable the local paper-index service with an independently verified worker SHA-256")
	cmd.Flags().Func("desktop-paper-worker-sha256", "Enable the bundled local paper index for this desktop boot with a pinned sibling worker and one job", func(value string) error {
		var pin [32]byte
		if options.desktopPaperPin != "" || !readerDigest(value, &pin) {
			return errPaper
		}
		options.desktopPaperPin = value
		return nil
	})
	options.fixture.flags(cmd)
	return cmd
}

type runOptions struct {
	peerOptions
	wasm                    wasmOptions
	owner, authorityNetwork string
	workflowPin             [32]byte
	desktopLifecycle        bool
	desktopReview           bool
	agents                  bool
	localEVM                string
	localCheckers           []string
	storageConfig           string
	hostAgents              bool
	desktopLaunch           bool
	desktopAvailability     bool
	paperPin                string
	desktopPaperPin         string
	mailbox                 mailboxOptions
	reader                  readerOptions
	resume                  resumeOptions
	stage                   stageOptions
	requester               requesterOptions
	activate                string
	fixture                 fixtureOptions
	// trace keeps a record of every step, not only the failed and slow
	// ones. metrics is a loopback address that answers with the counts.
	trace   bool
	metrics string
}

func run(ctx context.Context, dir string, log *slog.Logger, options runOptions) (result error) {
	if !filepath.IsAbs(dir) {
		return errProfile
	}
	checkers, err := localCheckerKeys(options.localEVM, options.localCheckers)
	if err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	// Everything this program does can leave a record. Where the records
	// are kept is known once the profile is open.
	service := "node"
	if options.wasm.managed {
		service = "clone"
	}
	records := observe.Open(observe.Options{Service: service, Log: log, All: options.trace})
	defer records.Close()
	ctx = observe.Into(ctx, records)
	cfg, err := options.config()
	if err != nil {
		return err
	}
	bundled := options.desktopPaperPin != ""
	if bundled && (!options.desktopLifecycle || options.paperPin != "" || cfg.Enabled ||
		options.owner != "" || options.authorityNetwork != "" || options.desktopLaunch ||
		options.desktopAvailability || len(options.mailbox) > 0) {
		return errPaper
	}
	var owner identity.Owner
	if options.owner != "" || options.authorityNetwork != "" {
		if cfg.Enabled && cfg.Network != options.authorityNetwork {
			return errIdentity
		}
		owner, err = identity.PinOwner(options.authorityNetwork, options.owner)
		if err != nil {
			return errIdentity
		}
	}
	budgetStart := startupLimit
	if options.wasm.enabled() || options.resume.worker != "" || options.stage.worker != "" || options.requester.worker != "" {
		budgetStart = 30 * time.Second
		if options.wasm.allowance != nil {
			budgetStart += options.wasm.allowance()
		}
	}
	startup, cancel := context.WithTimeout(ctx, budgetStart)
	defer cancel()
	input, err := options.reader.load(startup, cfg)
	if err != nil {
		return err
	}
	var watches watchInbox
	if err := watches.configure(options.reader.watchers, input, &cfg); err != nil {
		return err
	}
	resume, err := options.resume.load(startup, cfg)
	if err != nil {
		return err
	}
	stage, err := options.stage.load(startup, cfg)
	if err != nil {
		return err
	}
	request, err := options.requester.load(startup, cfg)
	if err != nil {
		return err
	}
	if request != nil && (stage != nil || resume != nil || input != nil || options.owner != "" ||
		options.authorityNetwork != "" || options.paperPin != "" || len(options.probe) != 0) {
		return errRequester
	}
	if options.activate != "" && resume == nil {
		return errResumeProvider
	}
	if options.desktopLaunch && request == nil && (resume == nil || resume.selection == [32]byte{}) {
		return errRequester
	}
	if options.desktopAvailability && input == nil && (resume == nil || !resume.standby) {
		return errDesktopAvailability
	}
	if stage != nil && resume != nil {
		return errStageProvider
	}
	openStore := storage.Open
	openProfile := profile.Open
	usesLease := resume != nil || stage != nil || request != nil
	if options.wasm.enabled() {
		if options.wasm.open == nil || !cfg.Enabled || cfg.Network != "wasm" || len(cfg.Listen) != 1 || len(options.probe) > 0 || cfg.ProbeRelay || input != nil || usesLease || len(options.mailbox) != 0 || bundled || options.owner != "" || options.authorityNetwork != "" || options.paperPin != "" || options.workflowPin != ([32]byte{}) || options.desktopLifecycle || options.desktopReview || options.agents {
			return errWasmProfile
		}
		openStore, openProfile = storage.OpenExisting, profile.OpenExisting
	}
	workflowEnabled := options.workflowPin != ([32]byte{})
	if workflowEnabled {
		// Owner plaintext is never available to a serving, relay or guest
		// execution role. Require an independently initialized node.
		if options.owner == "" || cfg.Enabled || usesLease || input != nil || bundled ||
			options.paperPin != "" || len(options.mailbox) > 0 || len(options.probe) > 0 {
			return errWorkflow
		}
		openStore, openProfile = storage.OpenExisting, profile.OpenExisting
	}
	if bundled && (usesLease || input != nil) {
		return errPaper
	}
	rejoining := input != nil && input.Rejoin != nil
	if rejoining {
		if usesLease || len(options.mailbox) > 0 || options.owner != "" || options.authorityNetwork != "" ||
			options.paperPin != "" || len(options.probe) != 0 || cfg.ProbeRelay {
			return errReader
		}
		openProfile = profile.OpenExisting
		openStore = func(ctx context.Context, dir string) (*storage.Store, error) {
			return storage.OpenRejoiningRequester(ctx, dir, *input.Rejoin)
		}
	}
	if len(options.mailbox) > 0 {
		if usesLease || input != nil || options.owner != "" || options.authorityNetwork != "" || options.paperPin != "" ||
			!options.mailbox.matches(cfg) {
			return errMailbox
		}
		openStore, openProfile = storage.OpenExisting, profile.OpenExisting
	}
	if usesLease {
		if input != nil || options.owner != "" || options.authorityNetwork != "" || options.paperPin != "" || len(options.probe) != 0 {
			if stage != nil {
				return errStageProvider
			}
			return errResumeProvider
		}
		if st, err := os.Lstat(dir); err != nil || !st.IsDir() {
			return errProfile
		}
		openStore = storage.OpenExisting
		openProfile = profile.OpenExisting
		if stage != nil {
			openStore = func(ctx context.Context, dir string) (*storage.Store, error) {
				if stage.standby {
					return storage.OpenStandbyStaging(ctx, dir, stage.release, stage.history, stage.slot)
				}
				return storage.OpenStaging(ctx, dir, stage.release, stage.history, stage.slot)
			}
		} else if resume != nil && resume.selection != [32]byte{} {
			openStore = func(ctx context.Context, dir string) (*storage.Store, error) {
				return storage.OpenCommittedRequester(ctx, dir, resume.grant.Members()[0].Slot.Deployment, resume.selection, resume.release, resume.grant.Uncertainty(), resume.grant.Digest(), resume.listing.Activation)
			}
		} else if request != nil {
			openStore = func(ctx context.Context, dir string) (*storage.Store, error) {
				if len(request.contacts) == 4 {
					return storage.OpenHandoverRequester(ctx, dir, request.deployment, request.digest, request.release)
				}
				return storage.OpenRequester(ctx, dir, request.deployment, request.digest, request.release)
			}
		}
	}
	p, err := openProfile(dir)
	if err != nil {
		return fmt.Errorf("%w: %w", errProfile, err)
	}
	// Hold the writer lock through the final store transaction and close.
	defer func() {
		if err := p.Close(); err != nil {
			result = errors.Join(result, fmt.Errorf("%w: %w", errShutdown, err))
		}
	}()
	if err := startup.Err(); err != nil {
		return err
	}
	records.Keep(filepath.Join(p.Dir(), "logs"))
	limits := p.Settings().Limits
	if bundled {
		// Keep the one-job, local-only budget for this boot. A paused or
		// manually managed profile cannot opt in via the desktop.
		if !p.AllowsBundledPaper() {
			return errPaper
		}
		limits = settings.Limits{MaxJobs: 1, MemoryBytes: 512 << 20, StorageBytes: 128 << 20, ShutdownMS: limits.ShutdownMS}
	}
	store, err := openStore(startup, p.Dir())
	if errors.Is(err, storage.ErrStagingSlot) {
		if rejoining {
			return errReader
		}
		if resume != nil {
			return errResumeProvider
		}
		if request != nil {
			return errRequester
		}
		return errStageProvider
	}
	if err != nil {
		return fmt.Errorf("%w: %w", errStorage, err)
	}
	defer store.Close()
	pin, err := store.PeerPin(startup)
	if err != nil {
		return fmt.Errorf("%w: %w", errIdentity, err)
	}
	load := peer.LoadExisting
	if pin == nil {
		if options.wasm.enabled() || usesLease || rejoining || len(options.mailbox) > 0 || workflowEnabled {
			return errIdentity
		}
		load = peer.LoadOrCreate
	}
	transport, err := load(p.Dir())
	if err != nil {
		return fmt.Errorf("%w: %w", errIdentity, err)
	}
	defer transport.Close()
	if err := store.BindPeer(startup, transport.Public()); err != nil {
		return fmt.Errorf("%w: %w", errIdentity, err)
	}
	closeFixture, err := options.prepareFixture(startup, &limits, p.Dir())
	if err != nil {
		return err
	}
	if closeFixture != nil {
		defer closeFixture()
		if options.wasm.enabled() {
			return errWasmProfile
		}
		if workflowEnabled {
			return errWorkflow
		}
		if bundled {
			return errPaper
		}
	}
	var workflows *workflow.Service
	if workflowEnabled {
		workflows, err = workflow.Open(startup, p.Dir(), store, owner, [32]byte(transport.Public()), options.workflowPin)
		if err != nil {
			return errWorkflow
		}
	}
	capacity, err := scheduler.New(limits)
	if err != nil {
		return fmt.Errorf("%w: %w", errProfile, err)
	}
	if len(options.mailbox) > 0 {
		if err := options.mailbox.prepare(startup, p.Dir(), &cfg, store, transport, capacity, limits); err != nil {
			return err
		}
	}
	var papers paper.Service
	if bundled {
		papers, err = worker.OpenBundledPaper(startup, p.Dir(), options.desktopPaperPin, limits, capacity)
		if err != nil {
			return errPaper
		}
	} else if options.paperPin != "" {
		papers, err = worker.OpenPaper(startup, p.Dir(), options.paperPin, limits, capacity)
		if err != nil {
			return errPaper
		}
	}
	var serving *resumedProvider
	var staging *stagedProvider
	var requester *requesterSession
	var session *providerSession
	if resume != nil {
		serving, err = resume.prepare(ctx, startup, p.Dir(), transport, store, capacity, &cfg, options.activate)
		if err != nil {
			return err
		}
		session = serving.providerSession
	} else if stage != nil {
		staging, err = stage.prepare(ctx, startup, p.Dir(), transport, store, capacity, &cfg)
		if err != nil {
			return err
		}
		session = staging.providerSession
	} else if request != nil {
		requester, err = request.prepare(ctx, startup, p.Dir(), transport, store, capacity, &cfg)
		if err != nil {
			return err
		}
		session = requester.providerSession
	}
	var app wasmSession
	if options.wasm.enabled() {
		app, err = options.wasm.open(ctx, startup, p.Dir(), transport, store, capacity, &cfg)
		if err != nil {
			return err
		}
		defer app.Close()
	}
	points, err := options.meeting(p.Dir())
	if err != nil {
		return err
	}
	if points != nil {
		// A node that is itself listed does not hold a place at itself.
		for _, point := range points.Contacts() {
			if !bytes.Equal(point.PublicKey, transport.Public()) {
				cfg.Points = append(cfg.Points, point)
			}
		}
		log.InfoContext(startup, "meeting_points", slog.Uint64("generation", points.Generation), slog.Int("count", len(points.Points)))
	}
	nodes, err := options.nodes(p.Dir())
	if err != nil {
		return err
	}
	for _, node := range nodes {
		known := bytes.Equal(node.PublicKey, transport.Public())
		for _, invited := range cfg.Invited {
			known = known || bytes.Equal(invited, node.PublicKey)
		}
		if !known {
			cfg.Invited = append(cfg.Invited, node.PublicKey)
		}
	}
	var places placeSession
	if options.hostAgents {
		if !options.agents || openPlaces == nil || cfg.Network != "wasm" || cfg.Reach != loopback.Network || len(cfg.Listen) != 1 || cfg.Meet || options.wasm.enabled() {
			return errTransport
		}
		if places, err = openPlaces(ctx, p.Dir(), cfg.Listen[0], transport, log); err != nil {
			return err
		}
		defer places.Close()
		cfg.Place = places
	}
	options.remembered(ctx, p.Dir(), &cfg, log)
	host, startErr := options.start(ctx, startup, cfg, transport, log)
	if startErr == nil && app != nil {
		startErr = app.Stage(startup, host)
	}
	if startErr == nil && staging != nil {
		// Commit only after the actual listener set binds. No inbound
		// operation may race first enrollment or advance this release.
		if staging.life.Err() != nil || store.AuthorizeStaging(startup, stage.release, stage.history) != nil {
			startErr = errStageProvider
		}
	}
	if startErr == nil && serving != nil {
		if err := monitor.SampleOnce(startup, p.Dir(), capacity); err != nil {
			startErr = errCheckTelemetry
		} else {
			startErr = serving.restore(startup, resume, host)
		}
	}
	var server *api.Server
	records.Gauge("bunker_jobs_active", "Worker runs in progress.", func() float64 { return float64(capacity.Stats().ActiveJobs) })
	records.Gauge("bunker_memory_reserved_bytes", "Memory held for worker runs.", func() float64 { return float64(capacity.Stats().MemoryBytes) })
	records.Gauge("bunker_peers_connected", "Connections to other nodes.", func() float64 { return float64(host.Stats().Connections) })
	if options.metrics != "" {
		// Counts are an extra. A port that is taken does not stop the node.
		if err := records.Serve(ctx, options.metrics); err != nil {
			log.WarnContext(ctx, "metrics are off", slog.String("reason", "address_unavailable"))
		}
	}
	control := api.Config{
		Observe: records,
		Dir:     p.Dir(), State: store, Owner: owner, Capacity: capacity,
		NodeReview:    nodeReview(store, host, papers, session, workflows),
		DesktopReview: options.desktopReview,
		Workflow:      workflows,
		Paper:         papers, DesktopLifecycle: options.desktopLifecycle,
		DesktopLaunch:       options.desktopLaunch,
		DesktopAvailability: options.desktopAvailability,
		DesktopPaper:        bundled,
		Peers:               func() uint32 { return uint32(host.Stats().Connections) },
	}
	if options.desktopLifecycle {
		control.ProviderControl = providerHandler(p.Dir(), false)
	}
	if session != nil {
		control.DrainProvider = session.drain
	}
	if serving != nil && resume.standby {
		control.StandbyAvailability = serving
	}
	if serving != nil && resume.selection != [32]byte{} {
		// Cancel must also stop the restored hybrid worker and release its
		// in-memory capacity before acknowledging the durable cancellation.
		control.RequesterDeployment = serving.member.Slot.Deployment
		control.InspectLaunch = func(call context.Context, caller, deployment string) (api.LaunchStatus, error) {
			return serving.providerSession.inspectLaunch(call, store, caller, deployment, resume.selection, resume.release, nil, resume.grant.Uncertainty())
		}
	}
	if startErr == nil && options.storageConfig != "" {
		if options.hostAgents {
			startErr = errStorage
		} else {
			var closeStorage func()
			closeStorage, startErr = configureStorage(&control, options.storageConfig, p.Dir())
			if startErr == nil {
				defer closeStorage()
			}
		}
	}
	if startErr == nil && requester != nil {
		if !requester.matches(host.Contact(), requester.members) || requester.life.Err() != nil {
			startErr = errRequester
		} else {
			control.RequesterDeployment = requester.deployment
			control.Handover = len(requester.members) == 4
			control.InspectLaunch = func(call context.Context, caller, deployment string) (api.LaunchStatus, error) {
				return requester.providerSession.inspectLaunch(call, store, caller, deployment, requester.digest, requester.release, requester.review.Load(), requester.skew)
			}
			control.CommitLaunch = requester.commitLaunch
			if requester.staging {
				if control.Handover {
					control.ReserveHandover = func(call context.Context, caller, deployment string, digest [32]byte) ([4][32]byte, error) {
						return requester.reserve(call, host, caller, deployment, digest)
					}
				} else {
					control.ReservePlacement = func(call context.Context, caller, deployment string, digest [32]byte) ([3][32]byte, error) {
						pins, err := requester.reserve(call, host, caller, deployment, digest)
						return [3][32]byte(pins[:3]), err
					}
				}
				control.PrepareLaunch = func(call context.Context, caller, deployment string, digest [32]byte) ([32]byte, []byte, error) {
					return requester.prepareLaunch(call, host, caller, deployment, digest)
				}
			}
		}
	}
	if startErr == nil && input != nil {
		reader, err := options.reader.open(startup, host, store, *input)
		switch {
		case startup.Err() != nil:
			startErr = startup.Err()
		case err != nil || reader == nil:
			startErr = errReader
		default:
			control.PublicReader = reader
			control.ReaderAvailability = reader
			watches.reader.Store(reader)
		}
	}
	control.PaperBuild = options.agents
	var agents agentSession
	if startErr == nil && options.localEVM != "" && (!options.agents || options.hostAgents || openAgents == nil || len(nodes) < 4) {
		startErr = settlement.ErrState
	}
	if startErr == nil && options.agents && openAgents != nil {
		var reach agentNet
		if len(nodes) > 0 {
			reach = agentNet{place: host.Place, nodes: nodes, checkers: checkers}
		}
		reach.payments, startErr = settlement.Open(startup, p.Dir(), options.localEVM)
		if startErr == nil {
			agents, err = openAgents(ctx, p.Dir(), reach, log)
		}
		if startErr == nil && err != nil {
			// The node stays useful and reachable without them.
			log.WarnContext(ctx, "agents unavailable")
			if reach.payments != nil {
				startErr = err
			}
		} else if agents != nil {
			defer agents.Close()
			control.Agents = agents
			if reach.payments != nil {
				if paid, ok := agents.(paymentHost); ok {
					control.LocalPayment = paid.localPayment
					control.LocalPaymentSponsored = reach.payments.Sponsored()
					control.LocalPricePerSlotWei = reach.payments.HourlyPerSlot()
				} else {
					startErr = settlement.ErrState
				}
			}
			control.OwnerService = newOwnerService(p.Dir())
			control.Builder = localBuilder()
			control.Harness = localHarness(p.Dir())
			installGitHub(&control)
		}
	}
	if startErr == nil {
		control.Diagnostics = hostDiagnostics(p.Dir(), control.Builder)
		server, startErr = api.Start(control)
	}
	if startErr == nil {
		startErr = startup.Err()
	}
	cancel()
	watchCtx, stopWatch := context.WithCancel(ctx)
	var stopped <-chan struct{}
	var timersDone <-chan struct{}
	if startErr == nil {
		if session != nil {
			session.enable()
		}
		log.InfoContext(ctx, "ready",
			slog.String("generation", strconv.FormatUint(store.Generation(), 10)),
			slog.Bool("recovered", store.Recovered()))
		stopped = options.fixture.start(watchCtx, capacity, log)
		if stopped == nil && (bundled || p.Settings().Limits.MaxJobs > 0) {
			stopped = monitor.Start(watchCtx, p.Dir(), capacity, log)
		}
		if staging != nil {
			staging.start(host, log)
		}
		if serving != nil && resume.standby {
			serving.startStandby(resume, host, log)
		}
		if agents != nil {
			go agents.Resume()
		}
		if places != nil {
			go places.Resume()
		}
		if workflows != nil {
			timersDone = server.StartWorkflowTimers(watchCtx)
		}
		startErr = server.Wait(ctx)
	}
	stopWatch()
	if agents != nil {
		agents.Close()
	}
	if places != nil {
		places.Close()
	}
	if app != nil {
		app.Drain()
	}
	capacity.Drain()
	if session != nil {
		session.drain()
	}

	// A signal cancels normal operations. The final clean marker needs its own
	// finite budget, including when a signal raced with the startup commit.
	budget := time.Duration(p.Settings().Limits.ShutdownMS) * time.Millisecond
	shutdown, finish := context.WithTimeout(context.WithoutCancel(ctx), budget)
	defer finish()
	var stopErr error
	if server != nil {
		stopErr = server.Shutdown(shutdown)
	}
	if host != nil {
		stopErr = errors.Join(stopErr, host.Close())
	}
	if session != nil {
		stopErr = errors.Join(stopErr, session.shutdown(shutdown))
	}
	if stopErr != nil {
		return fmt.Errorf("%w: %w", errShutdown, stopErr)
	}
	if timersDone != nil {
		select {
		case <-timersDone:
		case <-shutdown.Done():
			return errShutdown
		}
	}
	if stopped != nil {
		select {
		case <-stopped:
		case <-shutdown.Done():
			return errShutdown
		}
	}
	if err := store.Shutdown(shutdown); err != nil {
		return fmt.Errorf("%w: %w", errShutdown, err)
	}
	return startErr
}
