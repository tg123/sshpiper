package main

import (
	"github.com/tg123/sshpiper/libplugin"
	"github.com/tg123/sshpiper/libplugin/skel"
	"github.com/urfave/cli/v2"
)

func main() {
	libplugin.CreateAndRunPluginTemplate(&libplugin.PluginTemplate{
		Name:  "workingdir",
		Usage: "sshpiperd workingdir plugin",
		Flags: []cli.Flag{
			&cli.StringFlag{
				Name:    "root",
				Usage:   "path to root working directory",
				Value:   "/var/sshpiper",
				EnvVars: []string{"SSHPIPERD_WORKINGDIR_ROOT"},
			},
			&cli.BoolFlag{
				Name:    "no-check-perm",
				Usage:   "disable 0400 checking",
				EnvVars: []string{"SSHPIPERD_WORKINGDIR_NOCHECKPERM"},
			},
			&cli.BoolFlag{
				Name:    "strict-hostkey",
				Usage:   "upstream host public key must be in known_hosts file, otherwise drop the connection",
				EnvVars: []string{"SSHPIPERD_WORKINGDIR_STRICTHOSTKEY"},
			},
			&cli.BoolFlag{
				Name:    "no-password-auth",
				Usage:   "disable password authentication and only use public key authentication",
				EnvVars: []string{"SSHPIPERD_WORKINGDIR_NOPASSWORD_AUTH"},
			},
			&cli.BoolFlag{
				Name:    "recursive-search",
				Usage:   "search subdirectories under user directory for upsteam",
				EnvVars: []string{"SSHPIPERD_WORKINGDIR_RECURSIVESEARCH"},
			},
			&cli.BoolFlag{
				Name:    "check-totp",
				Usage:   "check totp code for 2FA, totp file should be in user directory named `totp`",
				EnvVars: []string{"SSHPIPERD_WORKINGDIR_CHECKTOTP"},
			},
		},
		CreateConfig: func(c *cli.Context) (*libplugin.SshPiperPluginConfig, error) {
			fac := workdingdirFactory{
				root:            c.String("root"),
				noPasswordAuth:  c.Bool("no-password-auth"),
				noCheckPerm:     c.Bool("no-check-perm"),
				strictHostKey:   c.Bool("strict-hostkey"),
				recursiveSearch: c.Bool("recursive-search"),
			}

			checktotp := c.Bool("check-totp")

			skel := skel.NewSkelPlugin(fac.listPipe)
			config := skel.CreateConfig()
			config.NextAuthMethodsCallback = func(conn libplugin.ConnMetadata) ([]string, error) {
				auth := []string{"publickey"}

				if !fac.noPasswordAuth {
					auth = append(auth, "password")
				}

				if checktotp {
					if conn.GetMeta("totp") != "checked" {
						auth = []string{"keyboard-interactive"}
					}
				}

				return auth, nil
			}

			if checktotp {
				config.KeyboardInteractiveCallback = newTOTPAuthenticator(&fac).challenge
			}

			return config, nil
		},
	})
}
