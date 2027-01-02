package main

// `auth-server keys generate --dir D [--bits 4096]` (Phase 2 WP2): writes a new
// signing key D/<kid>.pem and prints the kid. It does not activate the key.

import (
	"flag"
	"fmt"
	"os"

	"icarus-auth-ms/internal/crypto"
)

func runKeysCommand(args []string) int {
	if len(args) == 0 || args[0] != "generate" {
		fmt.Fprintln(os.Stderr, "usage: auth-server keys generate --dir <signing-keys-dir> [--bits 4096]")
		return 2
	}
	fs := flag.NewFlagSet("keys generate", flag.ContinueOnError)
	dir := fs.String("dir", "", "signing keys directory (ICARUS_SIGNING_KEYS_DIR)")
	bits := fs.Int("bits", 4096, "RSA key size")
	if err := fs.Parse(args[1:]); err != nil {
		return 2
	}
	if *dir == "" {
		fmt.Fprintln(os.Stderr, "keys generate: --dir is required")
		return 2
	}
	kid, path, err := crypto.GenerateRingKey(*dir, *bits)
	if err != nil {
		fmt.Fprintln(os.Stderr, "keys generate:", err)
		return 1
	}
	fmt.Fprintf(os.Stderr, "wrote %s (%d bits). It is published once auth-ms restarts with it in the ring; activate it later with ICARUS_SIGNING_KEY_ACTIVE=%s\n", path, *bits, kid)
	fmt.Println(kid)
	return 0
}
