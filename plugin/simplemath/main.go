//go:build full

package main

import (
	"fmt"
	"math/rand"
	"strconv"

	"github.com/tg123/sshpiper/libplugin"
	"github.com/urfave/cli/v2"
)

func main() {
	libplugin.CreateAndRunPluginTemplate(&libplugin.PluginTemplate{
		Name:  "simplemath",
		Usage: "sshpiperd simplemath plugin, do math before ssh login",
		CreateConfig: func(_ *cli.Context) (*libplugin.SshPiperPluginConfig, error) {
			return &libplugin.SshPiperPluginConfig{
				Peer: &libplugin.PeerConfig{SupportsV1: true, Challenge: func(_ *libplugin.ConnMeta, client libplugin.KeyboardInteractiveChallenge) error {
					_, _, err := challenge(client)
					return err
				}},
				KeyboardInteractiveCallback: func(conn libplugin.ConnMetadata, client libplugin.KeyboardInteractiveChallenge) (*libplugin.Upstream, error) {
					a, b, err := challenge(client)
					if err != nil {
						return nil, err
					}
					return &libplugin.Upstream{Auth: libplugin.CreateNextPluginAuth(map[string]string{
						"a": strconv.Itoa(a), "b": strconv.Itoa(b), "ans": strconv.Itoa(a + b),
					})}, nil
				},
			}, nil
		},
	})
}

func challenge(client libplugin.KeyboardInteractiveChallenge) (int, int, error) {
	if _, err := client("", "lets do math", "", false); err != nil {
		return 0, 0, err
	}
	for {
		a, b := rand.Intn(10), rand.Intn(10)
		ans, err := client("", "", fmt.Sprintf("what is %v + %v = ", a, b), true)
		if err != nil {
			return 0, 0, err
		}
		if ans == strconv.Itoa(a+b) {
			return a, b, nil
		}
	}
}
