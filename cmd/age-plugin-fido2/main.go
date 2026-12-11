// Command age-plugin-fido2 is a vendor-neutral age plugin that encrypts and
// decrypts files using any CTAP2 FIDO2 authenticator supporting hmac-secret
// with post-quantum hybrid ML-KEM-768 + P-256 recipients (age1tagpq1...).
package main

import (
	"context"
	"os"
	"os/signal"

	"github.com/smartcard-go/age-plugin-fido2/cmd/age-plugin-fido2/internal/cli"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	code := cli.Execute(ctx, os.Args[1:], os.Stdin, os.Stdout, os.Stderr)
	stop()
	os.Exit(code)
}
