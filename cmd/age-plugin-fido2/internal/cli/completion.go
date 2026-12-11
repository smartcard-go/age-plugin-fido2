package cli

import (
	"context"
	"fmt"
	"strconv"
	"strings"

	"github.com/smartcard-go/clikit/cobrax"
	"github.com/smartcard-go/ctap"
	"github.com/spf13/cobra"
)

var examples = map[string]string{
	"":            "age-plugin-fido2 list\nage-plugin-fido2 keygen -o fido2-identity.txt\nage-plugin-fido2 config show",
	"list":        "age-plugin-fido2 list\nage-plugin-fido2 list -t hid",
	"keygen":      "age-plugin-fido2 keygen -o fido2-identity.txt\nage-plugin-fido2 keygen --uv --rp example.com -o identity.txt\nage-plugin-fido2 keygen --device 0 --discoverable",
	"config show": "age-plugin-fido2 config show",
}

func (a *App) completeDevices(cmd *cobra.Command, args []string, toComplete string) ([]cobra.Completion, cobra.ShellCompDirective) {
	return cobrax.CompleteDynamic(cobrax.DefaultCompletionTimeout, func(ctx context.Context, _ *cobra.Command, _ []string, toComplete string) ([]cobra.Completion, cobra.ShellCompDirective) {
		devs, err := ctap.Discover(ctx, ctap.DiscoverOptions{Transport: ctap.TransportAuto})
		if err != nil {
			return nil, cobra.ShellCompDirectiveNoFileComp
		}
		var out []cobra.Completion
		for _, d := range devs {
			label := sanitizeLine(d.Name)
			if label == "" {
				label = string(d.Transport)
			}
			desc := fmt.Sprintf("%s (%s)", label, d.Transport)
			idx := strconv.Itoa(d.Index)
			if strings.HasPrefix(idx, toComplete) {
				out = append(out, cobra.CompletionWithDesc(idx, desc))
			}
			if d.Path != "" && strings.HasPrefix(strings.ToLower(d.Path), strings.ToLower(toComplete)) {
				out = append(out, cobra.CompletionWithDesc(d.Path, desc))
			}
			if d.Name != "" {
				out = append(out, cobra.CompletionWithDesc(d.Name, string(d.Transport)))
			}
		}
		return out, cobra.ShellCompDirectiveNoFileComp
	})(cmd, args, toComplete)
}
