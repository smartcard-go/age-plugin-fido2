package cli

import (
	"fmt"
	"strconv"
	"strings"

	"github.com/smartcard-go/clikit/clierr"
	"github.com/smartcard-go/clikit/sheet"
	"github.com/spf13/cobra"

	"github.com/smartcard-go/age-plugin-fido2/internal/token"
)

func (a *App) listCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "list",
		Short: "list connected FIDO2 authenticators and hmac-secret support",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			tr, err := a.parseTransport()
			if err != nil {
				return err
			}
			infos, err := token.List(cmd.Context(), tr)
			if err != nil {
				return err
			}
			if len(infos) == 0 {
				return clierr.Explain("no FIDO2 authenticators found", clierr.ErrNoCard)
			}

			s := sheet.New(a.Out)
			s.Header("index", "transport", "name", "ctap", "hmac-secret", "auth")
			for _, di := range infos {
				versions := "-"
				hmacCap := "-"
				authCap := "-"
				if di.Info != nil {
					versions = strings.Join(di.Info.Versions, ",")
					switch {
					case di.HasHMACSecretMC:
						hmacCap = "yes (single-touch mc)"
					case di.HasHMACSecret:
						hmacCap = "yes"
					default:
						hmacCap = "no"
					}
					var auths []string
					if di.HasPIN {
						auths = append(auths, "pin")
					}
					if di.HasUV {
						auths = append(auths, "uv")
					}
					if di.AlwaysUV {
						auths = append(auths, "alwaysUV")
					}
					if len(auths) > 0 {
						authCap = strings.Join(auths, ",")
					} else {
						authCap = "none"
					}
				} else if di.InfoErr != nil {
					versions = fmt.Sprintf("error: %s", sanitizeLine(di.InfoErr.Error()))
				}
				name := sanitizeLine(di.Descriptor.Name)
				if name == "" {
					name = sanitizeLine(di.Descriptor.Path)
				}
				s.Row(
					strconv.Itoa(di.Descriptor.Index),
					string(di.Descriptor.Transport),
					name,
					versions,
					hmacCap,
					authCap,
				)
			}
			return s.Flush()
		},
	}
}
