// Package cli implements the age-plugin-fido2 command-line interface on Cobra.
package cli

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"runtime/debug"
	"strings"

	"github.com/smartcard-go/clikit/clierr"
	"github.com/smartcard-go/clikit/cobrax"
	"github.com/smartcard-go/ctap"
	"github.com/smartcard-go/pcsc"
	"github.com/spf13/cobra"

	"github.com/smartcard-go/age-plugin-fido2/internal/identity"
	"github.com/smartcard-go/age-plugin-fido2/internal/token"
)

// ExitStatusError carries the exit code from the age plugin state machine,
// which has already reported any error through the plugin protocol.
type ExitStatusError int

func (c ExitStatusError) Error() string { return fmt.Sprintf("exit status %d", int(c)) }

// App holds I/O streams and parsed flags for one CLI invocation.
type App struct {
	In  io.Reader
	Out io.Writer
	Err io.Writer

	AskSecret func(prompt string) ([]byte, error)

	pluginMode string
	configFile string
	configUsed string
	device     string
	transport  string
	rpID       string
}

// Execute runs the age-plugin-fido2 CLI and returns the process exit code.
func Execute(ctx context.Context, args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	app := &App{In: stdin, Out: stdout, Err: stderr}
	root := app.NewRootCmd()

	err := cobrax.Execute(ctx, root, args, app.Err)
	if err == nil {
		return clierr.ExitOK
	}
	if code, ok := errors.AsType[ExitStatusError](err); ok {
		return int(code)
	}
	code := clierr.ExitCode(err, fidoClassifier)
	if code != clierr.ExitInterrupted {
		if msg := clierr.Reason(err); msg != "" {
			_, _ = fmt.Fprintln(app.Err, "age-plugin-fido2:", msg)
		}
	}
	return code
}

func fidoClassifier(err error) (int, bool) {
	switch {
	case errors.Is(err, ctap.ErrNotFound),
		errors.Is(err, token.ErrNotFound),
		errors.Is(err, pcsc.ErrNoReadersAvailable),
		errors.Is(err, pcsc.ErrNoSmartcard):
		return clierr.ExitNoCard, true
	case errors.Is(err, token.ErrPINMissing):
		return clierr.ExitAuth, true
	}
	if se, ok := errors.AsType[ctap.StatusError](err); ok {
		switch byte(se) {
		case ctap.StatusPINInvalid, ctap.StatusPINBlocked, ctap.StatusPINRequired,
			ctap.StatusPINAuthInvalid, ctap.StatusPINAuthBlocked,
			ctap.StatusUVInvalid, ctap.StatusUVBlocked:
			return clierr.ExitAuth, true
		}
	}
	return 0, false
}

// NewRootCmd constructs the root Cobra command and its subcommands.
func (a *App) NewRootCmd() *cobra.Command {
	a.Out = cmp.Or(a.Out, io.Discard)
	a.Err = cmp.Or(a.Err, io.Discard)

	root := &cobra.Command{
		Use:           "age-plugin-fido2",
		Short:         "post-quantum age encryption plugin using FIDO2 hmac-secret authenticators",
		Version:       version(),
		SilenceUsage:  true,
		SilenceErrors: true,
		Args:          cobra.NoArgs,
		PersistentPreRunE: func(cmd *cobra.Command, _ []string) error {
			switch cmd.Name() {
			case cobra.ShellCompRequestCmd, cobra.ShellCompNoDescRequestCmd, "completion", "help":
				return nil
			}
			if p := cmd.Parent(); p != nil && p.Name() == "completion" {
				return nil
			}
			return a.loadConfig(cmd)
		},
		RunE: func(cmd *cobra.Command, _ []string) error {
			if !cmd.Flags().Changed("age-plugin") {
				return cmd.Help()
			}
			return a.runPlugin(cmd.Context())
		},
	}
	root.SetIn(a.In)
	root.SetOut(a.Out)
	root.SetErr(a.Err)
	root.SetVersionTemplate("age-plugin-fido2 version {{.Version}}\n")

	pf := root.PersistentFlags()
	pf.StringVar(&a.configFile, "config", "", "path to YAML, TOML, or JSON config file (default: ~/.config/age-plugin-fido2/config.*; env AGE_PLUGIN_FIDO2_CONFIG)")
	pf.StringVarP(&a.device, "device", "d", "", "authenticator index, path, product name, or reader name (env AGE_PLUGIN_FIDO2_DEVICE)")
	pf.StringVarP(&a.transport, "transport", "t", "auto", "transport: auto, hid, or nfc (env AGE_PLUGIN_FIDO2_TRANSPORT)")
	_ = root.MarkPersistentFlagFilename("config", "yaml", "yml", "toml", "json")
	_ = root.RegisterFlagCompletionFunc("device", a.completeDevices)
	_ = root.RegisterFlagCompletionFunc("transport", cobrax.CompleteStatic(
		"auto\tdiscover both USB HID and NFC/PC/SC",
		"hid\tUSB CTAPHID authenticators",
		"nfc\tPC/SC NFC or CCID readers",
	))

	// age runs the plugin with --age-plugin=identity-v1 or recipient-v1 and
	// speaks the plugin protocol on stdin and stdout. Never read from config or env.
	root.Flags().StringVar(&a.pluginMode, "age-plugin", "", "age plugin state machine")
	_ = root.Flags().MarkHidden("age-plugin")

	root.AddCommand(
		a.keygenCmd(),
		a.listCmd(),
		a.configCmd(),
	)

	cobrax.AttachExamples(root, examples)
	cobrax.ApplyNoFileCompletions(root)
	return root
}

func (a *App) parseTransport() (ctap.TransportKind, error) {
	switch strings.ToLower(strings.TrimSpace(a.transport)) {
	case "", "auto":
		return ctap.TransportAuto, nil
	case "hid":
		return ctap.TransportHID, nil
	case "nfc":
		return ctap.TransportNFC, nil
	default:
		return "", clierr.Usage("invalid --transport %q: want auto, hid, or nfc", a.transport)
	}
}

// version is the module's version, as go install or the release built it.
func version() string {
	bi, ok := debug.ReadBuildInfo()
	if !ok || bi.Main.Version == "" || bi.Main.Version == "(devel)" {
		return "devel"
	}
	return bi.Main.Version
}

var _ = identity.Name
