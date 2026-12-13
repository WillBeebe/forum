package forum

import (
	"cmp"
	"fmt"
	"os"
	"slices"
	"time"
)

type activeEntry struct {
	signed SignedListing
	digest string
}

// Option configures a Directory at construction time.
type Option func(*Directory) error

// WithMaxClockSkew configures the maximum allowed future skew for IssuedAt timestamps.
// Defaults to 0 for strict deterministic offline verification.
func WithMaxClockSkew(d time.Duration) Option {
	return func(dir *Directory) error {
		if d < 0 {
			return fmt.Errorf("max clock skew must be >= 0, got %s", d)
		}
		dir.maxClockSkew = d
		return nil
	}
}

// WithWatermarks pre-seeds per-peer monotonic revision floors (e.g. from prior runs).
// Any subsequent listing for a seeded peer must have revision strictly greater than the floor.
func WithWatermarks(revs map[string]uint64) Option {
	return func(dir *Directory) error {
		for peerID, rev := range revs {
			if err := validateToken("watermark peer_id", peerID); err != nil {
				return err
			}
			if rev == 0 {
				return fmt.Errorf("watermark revision for %q must be >= 1", peerID)
			}
			if existing, ok := dir.highWater[peerID]; !ok || rev > existing {
				dir.highWater[peerID] = rev
			}
		}
		return nil
	}
}

// Directory verifies signed service listings, enforces per-peer monotonic
// revisions and expiry, and deterministically ranks matching peers.
type Directory struct {
	trust        *TrustStore
	maxClockSkew time.Duration
	active       map[string]activeEntry
	highWater    map[string]uint64
	lastDigest   map[string]string
}

// NewDirectory constructs a new verified service directory backed by trust.
func NewDirectory(trust *TrustStore, opts ...Option) (*Directory, error) {
	if trust == nil {
		return nil, fmt.Errorf("%w: trust store is required", ErrInvalidTrustConfig)
	}
	d := &Directory{
		trust:      trust,
		active:     make(map[string]activeEntry),
		highWater:  make(map[string]uint64),
		lastDigest: make(map[string]string),
	}
	for _, opt := range opts {
		if opt == nil {
			continue
		}
		if err := opt(d); err != nil {
			return nil, err
		}
	}
	return d, nil
}

// Upsert verifies a single signed listing against the operator trust store,
// enforces strictly monotonic per-peer revisions, checks validity timestamps
// at now, and updates the active directory entry.
//
// Trust and signature verification run strictly before revision checks so that
// unauthenticated listings can never poison monotonic revision state.
// Revision monotonicity is enforced before expiry so rollbacks/replays cannot
// hide behind ErrExpired; an authenticated newer revision that is already
// expired supersedes any older active listing for that peer and advances its
// high-water mark before returning ErrExpired.
func (d *Directory) Upsert(sl SignedListing, now time.Time) error {
	if err := d.trust.VerifySignedListing(sl); err != nil {
		return err
	}

	peerID := sl.Listing.PeerID
	digest := ListingDigest(sl.Listing)

	if hw, exists := d.highWater[peerID]; exists {
		if sl.Listing.Revision < hw {
			return fmt.Errorf("%w: peer %q rev %d < high-water rev %d",
				ErrRollback, peerID, sl.Listing.Revision, hw)
		}
		if sl.Listing.Revision == hw {
			if prevDigest, hasDigest := d.lastDigest[peerID]; hasDigest && prevDigest != "" && prevDigest != digest {
				return fmt.Errorf("%w: peer %q rev %d has conflicting digest %s != %s",
					ErrEquivocation, peerID, sl.Listing.Revision, digest[:12], prevDigest[:12])
			}
			return fmt.Errorf("%w: peer %q rev %d already accepted",
				ErrReplayRevision, peerID, sl.Listing.Revision)
		}
	}

	nowUTC := now.UTC()
	if sl.Listing.IssuedAt.After(nowUTC.Add(d.maxClockSkew)) {
		return fmt.Errorf("%w: peer %q rev %d issued_at %s is after evaluation time %s",
			ErrNotYetValid, sl.Listing.PeerID, sl.Listing.Revision,
			sl.Listing.IssuedAt.UTC().Format(time.RFC3339),
			nowUTC.Format(time.RFC3339))
	}
	if !nowUTC.Before(sl.Listing.ExpiresAt) {
		delete(d.active, peerID)
		d.highWater[peerID] = sl.Listing.Revision
		d.lastDigest[peerID] = digest
		return fmt.Errorf("%w: peer %q rev %d expired at %s (evaluated at %s)",
			ErrExpired, sl.Listing.PeerID, sl.Listing.Revision,
			sl.Listing.ExpiresAt.UTC().Format(time.RFC3339),
			nowUTC.Format(time.RFC3339))
	}

	cloned := SignedListing{
		Listing:   sl.Listing.Clone(),
		Signature: sl.Signature,
	}
	cloned.Listing.IssuedAt = cloned.Listing.IssuedAt.UTC()
	cloned.Listing.ExpiresAt = cloned.Listing.ExpiresAt.UTC()

	d.active[peerID] = activeEntry{
		signed: cloned,
		digest: digest,
	}
	d.highWater[peerID] = sl.Listing.Revision
	d.lastDigest[peerID] = digest
	return nil
}

// IngestBatch verifies and admits each listing in order, recording both
// accepted peers and structured rejections without aborting the batch.
func (d *Directory) IngestBatch(listings []SignedListing, now time.Time) IngestReport {
	report := IngestReport{
		TotalInput: len(listings),
		Rejections: []Rejection{},
	}
	acceptedSet := make(map[string]struct{})
	for i, sl := range listings {
		if err := d.Upsert(sl, now); err != nil {
			report.RejectedCount++
			if _, stillActive := d.active[sl.Listing.PeerID]; !stillActive {
				delete(acceptedSet, sl.Listing.PeerID)
			}
			report.Rejections = append(report.Rejections, Rejection{
				Index:    i,
				PeerID:   sl.Listing.PeerID,
				IssuerID: sl.Listing.IssuerID,
				Revision: sl.Listing.Revision,
				Code:     RejectionCode(err),
				Reason:   err.Error(),
				Err:      err,
			})
			continue
		}
		report.AcceptedCount++
		acceptedSet[sl.Listing.PeerID] = struct{}{}
	}

	acceptedPeers := make([]string, 0, len(acceptedSet))
	for peerID := range acceptedSet {
		acceptedPeers = append(acceptedPeers, peerID)
	}
	slices.Sort(acceptedPeers)

	report.AcceptedPeers = acceptedPeers
	report.ActivePeers = len(d.active)
	report.HighWaterMarks = d.HighWaterMarks()
	return report
}

// HighWaterMarks returns a copy of the highest accepted revision per peer.
// High-water marks persist even after listings expire to prevent rollback replays.
func (d *Directory) HighWaterMarks() map[string]uint64 {
	cp := make(map[string]uint64, len(d.highWater))
	for k, v := range d.highWater {
		cp[k] = v
	}
	return cp
}

// ActiveListings returns a deterministic, peer-ID-sorted snapshot of unexpired
// active listings at now.
func (d *Directory) ActiveListings(now time.Time) []SignedListing {
	nowUTC := now.UTC()
	peerIDs := make([]string, 0, len(d.active))
	for peerID, entry := range d.active {
		if !nowUTC.Before(entry.signed.Listing.ExpiresAt) {
			continue
		}
		if entry.signed.Listing.IssuedAt.After(nowUTC.Add(d.maxClockSkew)) {
			continue
		}
		peerIDs = append(peerIDs, peerID)
	}
	slices.Sort(peerIDs)
	out := make([]SignedListing, 0, len(peerIDs))
	for _, peerID := range peerIDs {
		entry := d.active[peerID]
		out = append(out, SignedListing{
			Listing:   entry.signed.Listing.Clone(),
			Signature: entry.signed.Signature,
		})
	}
	return out
}

// Search evaluates q against all currently active, unexpired verified listings
// at now and ranks matching peers deterministically by:
//  1. Availability state descending (available > degraded > busy > offline)
//  2. CostUnits ascending (lower advertised cost preferred; CostUnit lexicographically on mixed units)
//  3. AvailableSlots descending (more free slots preferred)
//  4. Capability focus ascending (fewer unrequested capabilities preferred)
//  5. PeerID lexicographical ascending (strict total-order tie-breaker; revision is never used to break ties)
//
// Search returns advisory candidates only and never authorizes work.
func (d *Directory) Search(q Query, now time.Time) (SearchResult, error) {
	if err := validateQuery(q); err != nil {
		return SearchResult{}, err
	}

	minAvail := q.MinAvailability
	if minAvail == "" {
		minAvail = AvailabilityBusy
	}

	nowUTC := now.UTC()
	var (
		activeCount    int
		expiredSkipped int
		matches        []RankedCandidate
	)

	for _, entry := range d.active {
		l := entry.signed.Listing
		if !nowUTC.Before(l.ExpiresAt) {
			expiredSkipped++
			continue
		}
		if l.IssuedAt.After(nowUTC.Add(d.maxClockSkew)) {
			continue
		}
		activeCount++

		if !hasAllExactCapabilities(l.Capabilities, q.Capabilities) {
			continue
		}
		if q.CostUnit != "" && l.CostUnit != q.CostUnit {
			continue
		}
		if q.MaxBudget != nil && l.CostUnits > *q.MaxBudget {
			continue
		}
		if l.Availability.Rank() < minAvail.Rank() {
			continue
		}
		if l.AvailableSlots < q.MinSlots {
			continue
		}

		cloned := l.Clone()
		matchedCaps := make([]string, len(q.Capabilities))
		copy(matchedCaps, q.Capabilities)

		var headroom *uint64
		if q.MaxBudget != nil {
			h := *q.MaxBudget - cloned.CostUnits
			headroom = &h
		}

		exactSet := len(q.Capabilities) > 0 && len(cloned.Capabilities) == len(q.Capabilities)
		matches = append(matches, RankedCandidate{
			PeerID:              cloned.PeerID,
			IssuerID:            cloned.IssuerID,
			Revision:            cloned.Revision,
			Digest:              entry.digest,
			DisplayName:         cloned.DisplayName,
			Endpoint:            cloned.Endpoint,
			Capabilities:        cloned.Capabilities,
			MatchedCapabilities: matchedCaps,
			ExactCapabilitySet:  exactSet,
			CostUnits:           cloned.CostUnits,
			CostUnit:            cloned.CostUnit,
			BudgetHeadroom:      headroom,
			Availability:        cloned.Availability,
			AvailableSlots:      cloned.AvailableSlots,
			ExpiresAt:           cloned.ExpiresAt.UTC(),
			Metadata:            cloned.Metadata,
			AdvisoryOnly:        true,
		})
	}

	slices.SortFunc(matches, compareCandidates)

	totalMatched := len(matches)
	if q.Limit > 0 && len(matches) > q.Limit {
		matches = matches[:q.Limit]
	}
	for i := range matches {
		matches[i].Rank = i + 1
	}
	if matches == nil {
		matches = []RankedCandidate{}
	}

	normalizedQuery := q
	normalizedQuery.MinAvailability = minAvail
	if q.Capabilities != nil {
		normalizedQuery.Capabilities = slices.Clone(q.Capabilities)
	}

	return SearchResult{
		EvaluatedAt:          nowUTC,
		Query:                normalizedQuery,
		TotalActiveListings:  activeCount,
		ExpiredSkipped:       expiredSkipped,
		TotalMatched:         totalMatched,
		Candidates:           matches,
		AdvisoryOnly:         true,
		AuthorizationGranted: false,
		Notice:               AdvisoryNotice,
	}, nil
}

func validateQuery(q Query) error {
	if q.Limit < 0 {
		return fmt.Errorf("%w: limit must be >= 0", ErrInvalidQuery)
	}
	if q.MinAvailability != "" && !q.MinAvailability.Valid() {
		return fmt.Errorf("%w: invalid min_availability %q", ErrInvalidQuery, q.MinAvailability)
	}
	if q.CostUnit != "" {
		if err := validateToken("cost_unit", q.CostUnit); err != nil {
			return fmt.Errorf("%w: %v", ErrInvalidQuery, err)
		}
	}
	seen := make(map[string]struct{}, len(q.Capabilities))
	for i, c := range q.Capabilities {
		if err := validateToken(fmt.Sprintf("capabilities[%d]", i), c); err != nil {
			return fmt.Errorf("%w: %v", ErrInvalidQuery, err)
		}
		if _, dup := seen[c]; dup {
			return fmt.Errorf("%w: duplicate requested capability %q", ErrInvalidQuery, c)
		}
		seen[c] = struct{}{}
	}
	return nil
}

func hasAllExactCapabilities(advertised, required []string) bool {
	if len(required) == 0 {
		return true
	}
	for _, req := range required {
		if !slices.Contains(advertised, req) {
			return false
		}
	}
	return true
}

func compareCandidates(a, b RankedCandidate) int {
	// 1. Higher availability rank first (available > degraded > busy > offline).
	if c := cmp.Compare(b.Availability.Rank(), a.Availability.Rank()); c != 0 {
		return c
	}
	// 2. Lower advertised cost first.
	if c := cmp.Compare(a.CostUnits, b.CostUnits); c != 0 {
		return c
	}
	// 2b. Deterministic cost unit ordering when costs are equal across units.
	if c := cmp.Compare(a.CostUnit, b.CostUnit); c != 0 {
		return c
	}
	// 3. Higher available slot count first.
	if c := cmp.Compare(b.AvailableSlots, a.AvailableSlots); c != 0 {
		return c
	}
	// 4. Fewer extra capabilities first (prefer exact specialist on tie).
	if c := cmp.Compare(len(a.Capabilities), len(b.Capabilities)); c != 0 {
		return c
	}
	// 5. Final strict total-order tie-breaker: PeerID lexicographical ascending.
	// Revision is intentionally excluded so peers cannot game rank via revision churn.
	return cmp.Compare(a.PeerID, b.PeerID)
}

// ParseDirectoryDocument strictly decodes a DirectoryDocument JSON payload.
func ParseDirectoryDocument(data []byte) (DirectoryDocument, error) {
	var doc DirectoryDocument
	if err := decodeStrictJSON(data, &doc); err != nil {
		return DirectoryDocument{}, fmt.Errorf("%w: %v", ErrInvalidListing, err)
	}
	if doc.Schema != DirectorySchemaV1 {
		return DirectoryDocument{}, fmt.Errorf("%w: got %q, want %q", ErrInvalidSchema, doc.Schema, DirectorySchemaV1)
	}
	return doc, nil
}

// LoadDirectoryDocument reads and strictly decodes a caller-supplied signed listings file.
func LoadDirectoryDocument(path string) (DirectoryDocument, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return DirectoryDocument{}, fmt.Errorf("read directory document %q: %w", path, err)
	}
	return ParseDirectoryDocument(data)
}

// ParseWatermarksDocument strictly decodes a WatermarksDocument JSON payload.
func ParseWatermarksDocument(data []byte) (WatermarksDocument, error) {
	var doc WatermarksDocument
	if err := decodeStrictJSON(data, &doc); err != nil {
		return WatermarksDocument{}, fmt.Errorf("parse watermarks: %w", err)
	}
	if doc.Schema != WatermarksSchemaV1 {
		return WatermarksDocument{}, fmt.Errorf("%w: got %q, want %q", ErrInvalidSchema, doc.Schema, WatermarksSchemaV1)
	}
	for peerID, rev := range doc.Revisions {
		if err := validateToken("watermark peer_id", peerID); err != nil {
			return WatermarksDocument{}, err
		}
		if rev == 0 {
			return WatermarksDocument{}, fmt.Errorf("watermark revision for %q must be >= 1", peerID)
		}
	}
	return doc, nil
}

// LoadWatermarksDocument reads and validates a per-peer revision watermark file.
func LoadWatermarksDocument(path string) (WatermarksDocument, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return WatermarksDocument{}, fmt.Errorf("read watermarks %q: %w", path, err)
	}
	return ParseWatermarksDocument(data)
}
