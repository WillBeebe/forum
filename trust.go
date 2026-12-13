package forum

import (
	"crypto/ed25519"
	"fmt"
	"os"
	"slices"
)

type compiledIssuer struct {
	issuerID     string
	publicKey    ed25519.PublicKey
	description  string
	allowedPeers map[string]struct{} // nil means unrestricted among peers
}

// TrustStore holds validated, immutable operator-pinned Ed25519 issuer keys.
type TrustStore struct {
	issuers map[string]compiledIssuer
}

// NewTrustStore validates cfg and compiles an immutable TrustStore.
func NewTrustStore(cfg TrustConfig) (*TrustStore, error) {
	if cfg.Schema != TrustSchemaV1 {
		return nil, fmt.Errorf("%w: %w: got %q, want %q", ErrInvalidTrustConfig, ErrInvalidSchema, cfg.Schema, TrustSchemaV1)
	}
	if len(cfg.Issuers) == 0 {
		return nil, fmt.Errorf("%w: at least one pinned issuer is required", ErrInvalidTrustConfig)
	}

	issuers := make(map[string]compiledIssuer, len(cfg.Issuers))
	for i, iss := range cfg.Issuers {
		if err := validateToken(fmt.Sprintf("issuers[%d].issuer_id", i), iss.IssuerID); err != nil {
			return nil, fmt.Errorf("%w: %v", ErrInvalidTrustConfig, err)
		}
		if _, dup := issuers[iss.IssuerID]; dup {
			return nil, fmt.Errorf("%w: duplicate issuer_id %q", ErrInvalidTrustConfig, iss.IssuerID)
		}
		pub, err := DecodePublicKey(iss.PublicKey)
		if err != nil {
			return nil, fmt.Errorf("%w: issuer %q: %v", ErrInvalidTrustConfig, iss.IssuerID, err)
		}

		var allowed map[string]struct{}
		if iss.AllowedPeers != nil {
			// Explicit empty slice [] compiles to a non-nil empty map (deny-all),
			// distinct from nil/omitted AllowedPeers (unrestricted).
			allowed = make(map[string]struct{}, len(iss.AllowedPeers))
			for j, peerID := range iss.AllowedPeers {
				if err := validateToken(fmt.Sprintf("issuers[%d].allowed_peers[%d]", i, j), peerID); err != nil {
					return nil, fmt.Errorf("%w: issuer %q: %v", ErrInvalidTrustConfig, iss.IssuerID, err)
				}
				if _, dup := allowed[peerID]; dup {
					return nil, fmt.Errorf("%w: issuer %q: duplicate allowed_peer %q", ErrInvalidTrustConfig, iss.IssuerID, peerID)
				}
				allowed[peerID] = struct{}{}
			}
		}

		issuers[iss.IssuerID] = compiledIssuer{
			issuerID:     iss.IssuerID,
			publicKey:    pub,
			description:  iss.Description,
			allowedPeers: allowed,
		}
	}

	return &TrustStore{issuers: issuers}, nil
}

// ParseTrustConfig strictly decodes a TrustConfig JSON payload.
func ParseTrustConfig(data []byte) (TrustConfig, error) {
	var cfg TrustConfig
	if err := decodeStrictJSON(data, &cfg); err != nil {
		return TrustConfig{}, fmt.Errorf("%w: %v", ErrInvalidTrustConfig, err)
	}
	return cfg, nil
}

// LoadTrustConfig reads, parses, and validates an operator trust configuration file.
func LoadTrustConfig(path string) (*TrustStore, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read trust config %q: %w", path, err)
	}
	cfg, err := ParseTrustConfig(data)
	if err != nil {
		return nil, err
	}
	return NewTrustStore(cfg)
}

// VerifySignedListing validates sl against operator-pinned issuer keys and optional peer allowlists.
func (ts *TrustStore) VerifySignedListing(sl SignedListing) error {
	if ts == nil {
		return fmt.Errorf("%w: nil trust store", ErrInvalidTrustConfig)
	}
	if err := sl.Listing.Validate(); err != nil {
		return err
	}
	iss, ok := ts.issuers[sl.Listing.IssuerID]
	if !ok {
		return fmt.Errorf("%w: %q is not pinned in trust config", ErrUnknownIssuer, sl.Listing.IssuerID)
	}
	if iss.allowedPeers != nil {
		if _, allowed := iss.allowedPeers[sl.Listing.PeerID]; !allowed {
			return fmt.Errorf("%w: issuer %q is not allowed to sign listings for peer %q", ErrUnauthorizedIssuerForPeer, sl.Listing.IssuerID, sl.Listing.PeerID)
		}
	}
	return VerifyListingSignature(sl, iss.publicKey)
}

// IssuerCount returns the number of pinned issuers in the TrustStore.
func (ts *TrustStore) IssuerCount() int {
	if ts == nil {
		return 0
	}
	return len(ts.issuers)
}

// IssuerIDs returns all pinned issuer IDs sorted lexicographically.
func (ts *TrustStore) IssuerIDs() []string {
	if ts == nil {
		return nil
	}
	ids := make([]string, 0, len(ts.issuers))
	for id := range ts.issuers {
		ids = append(ids, id)
	}
	slices.Sort(ids)
	return ids
}
