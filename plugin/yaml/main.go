//go:build full || e2e

package main

import (
	"github.com/tg123/sshpiper/libplugin"
	"github.com/tg123/sshpiper/libplugin/skel"
	"github.com/urfave/cli/v2"
)

func main() {
	plugin := newYamlPlugin()
	s := skel.NewSkelPlugin(plugin.listPipe)

	libplugin.CreateAndRunPluginTemplate(&libplugin.PluginTemplate{
		Name:  "yaml",
		Usage: "sshpiperd yaml plugin",
		Flags: []cli.Flag{
			&cli.StringSliceFlag{
				Name:        "config",
				Usage:       "path to yaml config files, can be globs as well",
				Required:    true,
				EnvVars:     []string{"SSHPIPERD_YAML_CONFIG"},
				Destination: &plugin.FileGlobs,
			},
			&cli.BoolFlag{
				Name:        "plain-authorized-keys",
				Usage:       "only match authorized_keys entries without options",
				EnvVars:     []string{"SSHPIPERD_YAML_PLAIN_AUTHORIZED_KEYS"},
				Destination: &s.PlainAuthorizedKeys,
			},
			&cli.BoolFlag{
				Name:        "no-check-perm",
				Usage:       "disable 0400 checking",
				EnvVars:     []string{"SSHPIPERD_YAML_NOCHECKPERM"},
				Destination: &plugin.NoCheckPerm,
			},
		},
		CreateConfig: func(c *cli.Context) (*libplugin.SshPiperPluginConfig, error) {
			return s.CreateConfig(), nil
		},
	})
}
