package forum

import (
	"crypto/ed25519"
	"crypto/sha256"
	"fmt"
	"time"
)

// SampleDataset contains a clean, valid operator trust configuration and a
// signed directory document suitable for CLI verification and search examples.
// No private keys are persisted in SampleDataset.
type SampleDataset struct {
	ReferenceTime time.Time         `json:"reference_time"`
	Trust         TrustConfig       `json:"trust"`
	Directory     DirectoryDocument `json:"directory"`
}

// BuildSampleDataset generates a valid sample trust configuration and signed
// directory with multiple peers, capabilities, budgets, availabilities, and a
// monotonic revision upgrade.
//
// When deterministic is true, ephemeral test-only Ed25519 keys are derived from
// fixed labels so examples and demos are 100% reproducible offline; when false,
// fresh keys are generated via crypto/rand. Private keys are never returned.
func BuildSampleDataset(now time.Time, deterministic bool) (SampleDataset, error) {
	nowUTC := now.UTC()
	pubAlpha, privAlpha, err := sampleKeypair("forum-sample-issuer-ops-alpha", deterministic)
	if err != nil {
		return SampleDataset{}, err
	}
	pubBeta, privBeta, err := sampleKeypair("forum-sample-issuer-ops-beta", deterministic)
	if err != nil {
		return SampleDataset{}, err
	}

	trust := TrustConfig{
		Schema: TrustSchemaV1,
		Issuers: []TrustedIssuer{
			{
				IssuerID:    "issuer-ops-alpha",
				PublicKey:   EncodePublicKey(pubAlpha),
				Description: "Sample operator key A (ephemeral example key)",
			},
			{
				IssuerID:     "issuer-ops-beta",
				PublicKey:    EncodePublicKey(pubBeta),
				Description:  "Sample operator key B scoped to specialist peers",
				AllowedPeers: []string{"peer-delta", "peer-echo"},
			},
		},
	}

	listings := []struct {
		listing ServiceListing
		priv    ed25519.PrivateKey
	}{
		{
			// Revision 1 of peer-alpha, superseded immediately below by revision 2.
			listing: ServiceListing{
				Schema:         ListingSchemaV1,
				PeerID:         "peer-alpha",
				IssuerID:       "issuer-ops-alpha",
				Revision:       1,
				IssuedAt:       nowUTC.Add(-2 * time.Hour),
				ExpiresAt:      nowUTC.Add(12 * time.Hour),
				DisplayName:    "Alpha Go Reviewer (v1)",
				Endpoint:       "local://peer-alpha",
				Capabilities:   []string{"code.review", "go.test"},
				CostUnits:      60,
				CostUnit:       "credits",
				Availability:   AvailabilityBusy,
				AvailableSlots: 1,
				Metadata:       map[string]string{"region": "local", "tier": "standard"},
			},
			priv: privAlpha,
		},
		{
			// Revision 2 of peer-alpha (monotonic upgrade: cheaper and available).
			listing: ServiceListing{
				Schema:         ListingSchemaV1,
				PeerID:         "peer-alpha",
				IssuerID:       "issuer-ops-alpha",
				Revision:       2,
				IssuedAt:       nowUTC.Add(-10 * time.Minute),
				ExpiresAt:      nowUTC.Add(24 * time.Hour),
				DisplayName:    "Alpha Go Reviewer",
				Endpoint:       "local://peer-alpha",
				Capabilities:   []string{"code.review", "go.test"},
				CostUnits:      40,
				CostUnit:       "credits",
				Availability:   AvailabilityAvailable,
				AvailableSlots: 4,
				Metadata:       map[string]string{"region": "local", "tier": "standard"},
			},
			priv: privAlpha,
		},
		{
			// Ties with peer-alpha on availability (available), cost (40), slots (4),
			// but has exact single capability "code.review" so ranks ahead for code.review-only queries.
			listing: ServiceListing{
				Schema:         ListingSchemaV1,
				PeerID:         "peer-bravo",
				IssuerID:       "issuer-ops-alpha",
				Revision:       1,
				IssuedAt:       nowUTC.Add(-15 * time.Minute),
				ExpiresAt:      nowUTC.Add(24 * time.Hour),
				DisplayName:    "Bravo Focused Reviewer",
				Endpoint:       "local://peer-bravo",
				Capabilities:   []string{"code.review"},
				CostUnits:      40,
				CostUnit:       "credits",
				Availability:   AvailabilityAvailable,
				AvailableSlots: 4,
				Metadata:       map[string]string{"region": "local", "tier": "specialist"},
			},
			priv: privAlpha,
		},
		{
			// Exact tie with peer-bravo on everything except peer_id ("peer-charlie" > "peer-bravo").
			listing: ServiceListing{
				Schema:         ListingSchemaV1,
				PeerID:         "peer-charlie",
				IssuerID:       "issuer-ops-alpha",
				Revision:       5,
				IssuedAt:       nowUTC.Add(-5 * time.Minute),
				ExpiresAt:      nowUTC.Add(24 * time.Hour),
				DisplayName:    "Charlie Focused Reviewer",
				Endpoint:       "local://peer-charlie",
				Capabilities:   []string{"code.review"},
				CostUnits:      40,
				CostUnit:       "credits",
				Availability:   AvailabilityAvailable,
				AvailableSlots: 4,
				Metadata:       map[string]string{"region": "local", "tier": "specialist"},
			},
			priv: privAlpha,
		},
		{
			// Cheaper peer (25 credits), available, signed by peer-scoped issuer-ops-beta.
			listing: ServiceListing{
				Schema:         ListingSchemaV1,
				PeerID:         "peer-delta",
				IssuerID:       "issuer-ops-beta",
				Revision:       3,
				IssuedAt:       nowUTC.Add(-20 * time.Minute),
				ExpiresAt:      nowUTC.Add(24 * time.Hour),
				DisplayName:    "Delta Budget Reviewer",
				Endpoint:       "local://peer-delta",
				Capabilities:   []string{"code.review", "go.test", "sec.audit"},
				CostUnits:      25,
				CostUnit:       "credits",
				Availability:   AvailabilityAvailable,
				AvailableSlots: 2,
				Metadata:       map[string]string{"region": "local", "tier": "economy"},
			},
			priv: privBeta,
		},
		{
			// Busy peer with lower cost (15 credits) — ranked below available peers.
			listing: ServiceListing{
				Schema:         ListingSchemaV1,
				PeerID:         "peer-echo",
				IssuerID:       "issuer-ops-beta",
				Revision:       1,
				IssuedAt:       nowUTC.Add(-30 * time.Minute),
				ExpiresAt:      nowUTC.Add(24 * time.Hour),
				DisplayName:    "Echo Busy Auditor",
				Endpoint:       "local://peer-echo",
				Capabilities:   []string{"code.review", "sec.audit"},
				CostUnits:      15,
				CostUnit:       "credits",
				Availability:   AvailabilityBusy,
				AvailableSlots: 1,
				Metadata:       map[string]string{"region": "local", "tier": "overflow"},
			},
			priv: privBeta,
		},
	}

	signed := make([]SignedListing, 0, len(listings))
	for _, item := range listings {
		sl, err := SignListing(item.listing, item.priv)
		if err != nil {
			return SampleDataset{}, fmt.Errorf("sign sample listing %q: %w", item.listing.PeerID, err)
		}
		signed = append(signed, sl)
	}

	return SampleDataset{
		ReferenceTime: nowUTC,
		Trust:         trust,
		Directory: DirectoryDocument{
			Schema:   DirectorySchemaV1,
			Listings: signed,
		},
	}, nil
}

func sampleKeypair(label string, deterministic bool) (ed25519.PublicKey, ed25519.PrivateKey, error) {
	if !deterministic {
		return GenerateKeypair()
	}
	seed := sha256.Sum256([]byte(label))
	priv := ed25519.NewKeyFromSeed(seed[:])
	pub := priv.Public().(ed25519.PublicKey)
	return pub, priv, nil
}
