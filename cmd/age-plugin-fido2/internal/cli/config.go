package cli

import (
	"os"

	clikitcfg "github.com/smartcard-go/clikit/config"
	"github.com/smartcard-go/clikit/sheet"
	"github.com/spf13/cobra"

	"github.com/smartcard-go/age-plugin-fido2/internal/identity"
)

func (a *App) loadConfig(cmd *cobra.Command) error {
	cfgFile := a.configFile
	if cfgFile == "" && !cmd.Flags().Changed("config") {
		cfgFile = os.Getenv("AGE_PLUGIN_FIDO2_CONFIG")
	}
	v, usedFile, err := clikitcfg.Load(cmd, clikitcfg.Options{
		AppName:       "age-plugin-fido2",
		EnvPrefix:     "AGE_PLUGIN_FIDO2",
		ConfigFile:    cfgFile,
		Defaults:      map[string]any{"transport": "auto", "rp": identity.DefaultRPID},
		ForbiddenKeys: clikitcfg.DefaultForbiddenSecretKeys,
	})
	if err != nil {
		return err
	}
	a.configUsed = usedFile
	a.device = v.GetString("device")
	a.transport = v.GetString("transport")
	a.rpID = v.GetString("rp")
	return nil
}

func (a *App) configCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "config",
		Short: "inspect resolved CLI configuration (flags, environment, and config file)",
	}
	cmd.AddCommand(&cobra.Command{
		Use:   "show",
		Short: "show active config file and resolved non-secret settings",
		Args:  cobra.NoArgs,
		RunE: func(*cobra.Command, []string) error {
			s := sheet.New(a.Out)
			cfgFile := a.configUsed
			if cfgFile == "" {
				cfgFile = "(none)"
			}
			s.Row("Config file", cfgFile)
			if a.device != "" {
				s.Row("Device", a.device)
			}
			s.Row("Transport", a.transport)
			s.Row("RP ID", a.rpID)
			return s.Flush()
		},
	})
	return cmd
}
