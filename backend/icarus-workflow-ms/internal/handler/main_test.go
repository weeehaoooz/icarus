package handler

import (
	"os"
	"testing"

	"icarus-common/crypto"
)

// testIssuer is the iss every hand-signed test token carries (Phase 2 WP3).
const testIssuer = "https://id.example.test"

func TestMain(m *testing.M) {
	crypto.SetIssuer(testIssuer)
	os.Exit(m.Run())
}
