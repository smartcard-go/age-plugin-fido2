package cli

import (
	"fmt"
	"os"
	"sync"
	"time"

	"github.com/smartcard-go/clikit/termio"
	"github.com/smartcard-go/ctap"
	"github.com/spf13/cobra"

	"github.com/smartcard-go/age-plugin-fido2/internal/identity"
	"github.com/smartcard-go/age-plugin-fido2/internal/token"
)

func (a *App) keygenCmd() *cobra.Command {
	var (
		userName      string
		requireUV     bool
		discoverable  bool
		forceTwoTouch bool
		outPath       string
	)
	cmd := &cobra.Command{
		Use:   "keygen",
		Short: "generate a new FIDO2 age-plugin-fido2 identity and age1tagpq1... recipient",
		Long: "Enrolls a FIDO2 credential with hmac-secret enabled and derives a post-quantum " +
			"hybrid ML-KEM-768 + P-256 recipient (age1tagpq1...). Uses single-touch hmac-secret-mc " +
			"on CTAP 2.2/2.3 authenticators, or falls back automatically to MakeCredential + GetAssertion.",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			tr, err := a.parseTransport()
			if err != nil {
				return err
			}
			askSecret := a.AskSecret
			if askSecret == nil {
				askSecret = termio.DefaultAskSecret
			}

			var touchOnce sync.Once
			onKeepAlive := func(status ctap.KeepAliveStatus) {
				if status == ctap.KeepAliveUPNeeded {
					touchOnce.Do(func() {
						_, _ = fmt.Fprintln(a.Err, "Touch your FIDO2 authenticator...")
					})
				}
			}

			res, err := token.Generate(cmd.Context(), token.GenerateOptions{
				Device:        a.device,
				Transport:     tr,
				RPID:          a.rpID,
				UserName:      userName,
				RequireUV:     requireUV,
				Discoverable:  discoverable,
				ForceTwoTouch: forceTwoTouch,
				OnKeepAlive:   onKeepAlive,
				PromptPIN: func(desc ctap.DeviceDescriptor, _ int) ([]byte, error) {
					return askSecret(fmt.Sprintf("FIDO2 PIN for %s: ", sanitizeLine(desc.Name)))
				},
			})
			if err != nil {
				return friendlyTokenError(err)
			}

			body := fmt.Sprintf("# created: %s\n# public key: %s\n# rp: %s\n%s\n",
				time.Now().UTC().Format(time.RFC3339),
				res.Recipient,
				sanitizeLine(res.Identity.RPID),
				res.Identity.String(),
			)
			if outPath == "" || outPath == "-" {
				_, err = fmt.Fprint(a.Out, body)
				return err
			}
			if err := os.WriteFile(outPath, []byte(body), 0o600); err != nil {
				return err
			}
			_, _ = fmt.Fprintf(a.Err, "Public key: %s\n", res.Recipient)
			return nil
		},
	}

	f := cmd.Flags()
	f.StringVar(&a.rpID, "rp", identity.DefaultRPID, "Relying Party ID for the FIDO2 credential (env AGE_PLUGIN_FIDO2_RP)")
	f.StringVar(&userName, "user", identity.DefaultRPID, "user name stored in the FIDO2 credential")
	f.BoolVar(&requireUV, "uv", false, "require user verification (PIN or biometrics) during decryption")
	f.BoolVar(&discoverable, "discoverable", false, "create a discoverable (resident) FIDO2 credential")
	f.BoolVar(&forceTwoTouch, "two-touch", false, "force two-touch MakeCredential + GetAssertion flow")
	_ = f.MarkHidden("two-touch")
	f.StringVarP(&outPath, "out", "o", "", "write the generated identity to FILE (mode 0600) instead of stdout")
	_ = cmd.MarkFlagFilename("out", "txt", "key")
	return cmd
}
