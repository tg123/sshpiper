package e2e_test

import (
	"fmt"
	"os"
	"path"
	"testing"
	"time"
	"uuid"
)

const luaScriptTemplate = `
-- Lua script for e2e testing

function sshpiper_on_new_connection(conn)
    return true
end

function sshpiper_on_noauth(conn)
    -- Allow none auth for specific user
    if conn.sshpiper_user == "lua_noauth_user" then
        return {
            host = "host-password:2222",
            username = "user",
            password = "pass",
        }
    end
    
    -- Reject other users trying none auth
    return nil
end

function sshpiper_on_password(conn, password)
    -- Route based on username
    if conn.sshpiper_user == "lua_password_simple" then
        return {
            host = "host-password:2222",
            username = "user",
        }
    end
    
    -- Route with username mapping
    if conn.sshpiper_user == "lua_mapped_user" then
        return {
            host = "host-password:2222",
            username = "user",
        }
    end
    
    -- Route to publickey host using password auth downstream
    -- but private key auth upstream
    if conn.sshpiper_user == "lua_password_to_publickey" then
        return {
            host = "host-publickey:2222",
            username = "user",
            private_key_data = [[%s]],
        }
    end
    
    -- Reject unknown users
    return nil
end

function sshpiper_on_publickey(conn, key)
    -- Accept publickey auth for specific user
    if conn.sshpiper_user == "lua_publickey_user" then
        return {
            host = "host-password:2222",
            username = "user",
            password = "pass",
        }
    end
    
    -- Reject other users
    return nil
end

function sshpiper_on_keyboard_interactive(conn, challenge)
    -- Accept keyboard-interactive for specific user
    if conn.sshpiper_user == "lua_kbdint_user" then
        -- Challenge the user
        local answer, err = challenge(conn.sshpiper_user, "Enter your response:", "Response:", true)
        
        -- Accept any response (for testing purposes)
        if answer and type(answer) == "string" then
            return {
                host = "host-password:2222",
                username = "user",
                password = "pass",
            }
        end
    end
    
    -- Reject other users
    return nil
end
`

func TestLua(t *testing.T) {
	luadir, err := os.MkdirTemp("", "")
	if err != nil {
		t.Fatalf("Failed to create temp dir: %v", err)
	}
	defer os.RemoveAll(luadir)

	// Generate SSH keys for upstream authentication
	if err := runCmdAndWait("rm", "-f", path.Join(luadir, "id_rsa")); err != nil {
		t.Errorf("failed to remove id_rsa: %v", err)
	}

	if err := runCmdAndWait(
		"ssh-keygen",
		"-N",
		"",
		"-f",
		path.Join(luadir, "id_rsa"),
	); err != nil {
		t.Errorf("failed to generate private key: %v", err)
	}

	// Copy public key to authorized_keys for upstream server
	if err := runCmdAndWait(
		"/bin/cp",
		path.Join(luadir, "id_rsa.pub"),
		"/publickey_authorized_keys/authorized_keys",
	); err != nil {
		t.Errorf("failed to copy public key: %v", err)
	}

	// Read the private key data
	privateKeyData, err := os.ReadFile(path.Join(luadir, "id_rsa"))
	if err != nil {
		t.Fatalf("Failed to read private key: %v", err)
	}

	// Create Lua script with private key data embedded
	luaScript := fmt.Sprintf(luaScriptTemplate, string(privateKeyData))
	luaScriptPath := path.Join(luadir, "routing.lua")

	if err := os.WriteFile(luaScriptPath, []byte(luaScript), 0o644); err != nil {
		t.Fatalf("Failed to write Lua script: %v", err)
	}

	// Dump Lua script to stdout for debugging
	_ = runCmdAndWait("cat", "-n", luaScriptPath)

	piperaddr, piperport := nextAvailablePiperAddress()

	piper, _, _, err := runCmd("/sshpiperd/sshpiperd",
		"-p",
		piperport,
		"/sshpiperd/plugins/lua",
		"--script",
		luaScriptPath,
	)
	if err != nil {
		t.Errorf("failed to run sshpiperd: %v", err)
	}

	defer killCmd(piper)
	waitForEndpointReady(piperaddr)

	t.Run("password_simple", func(t *testing.T) {
		randtext := uuid.New().String()
		targetfile := uuid.New().String()

		c, stdin, stdout, err := runCmd(
			"ssh",
			"-v",
			"-o",
			"StrictHostKeyChecking=no",
			"-o",
			"UserKnownHostsFile=/dev/null",
			"-p",
			piperport,
			"-l",
			"lua_password_simple",
			"127.0.0.1",
			fmt.Sprintf(`sh -c "echo -n %v > /shared/%v"`, randtext, targetfile),
		)
		if err != nil {
			t.Errorf("failed to ssh to piper, %v", err)
		}

		defer killCmd(c)

		enterPassword(stdin, stdout, "pass")

		time.Sleep(time.Second) // wait for file flush

		checkSharedFileContent(t, targetfile, randtext)
	})

	t.Run("password_with_user_mapping", func(t *testing.T) {
		randtext := uuid.New().String()
		targetfile := uuid.New().String()

		c, stdin, stdout, err := runCmd(
			"ssh",
			"-v",
			"-o",
			"StrictHostKeyChecking=no",
			"-o",
			"UserKnownHostsFile=/dev/null",
			"-p",
			piperport,
			"-l",
			"lua_mapped_user",
			"127.0.0.1",
			fmt.Sprintf(`sh -c "echo -n %v > /shared/%v"`, randtext, targetfile),
		)
		if err != nil {
			t.Errorf("failed to ssh to piper, %v", err)
		}

		defer killCmd(c)

		enterPassword(stdin, stdout, "pass")

		time.Sleep(time.Second) // wait for file flush

		checkSharedFileContent(t, targetfile, randtext)
	})

	t.Run("publickey_simple", func(t *testing.T) {
		randtext := uuid.New().String()
		targetfile := uuid.New().String()

		c, stdin, stdout, err := runCmd(
			"ssh",
			"-v",
			"-o",
			"StrictHostKeyChecking=no",
			"-o",
			"UserKnownHostsFile=/dev/null",
			"-p",
			piperport,
			"-l",
			"lua_password_to_publickey",
			"127.0.0.1",
			fmt.Sprintf(`sh -c "echo -n %v > /shared/%v"`, randtext, targetfile),
		)
		if err != nil {
			t.Errorf("failed to ssh to piper, %v", err)
		}

		defer killCmd(c)

		// Client uses password auth, but lua routes to publickey upstream with private key
		enterPassword(stdin, stdout, "pass")

		time.Sleep(time.Second) // wait for file flush

		checkSharedFileContent(t, targetfile, randtext)
	})

	t.Run("reject_unknown_user", func(t *testing.T) {
		c, stdin, stdout, err := runCmd(
			"ssh",
			"-v",
			"-o",
			"StrictHostKeyChecking=no",
			"-o",
			"UserKnownHostsFile=/dev/null",
			"-o",
			"PreferredAuthentications=password",
			"-p",
			piperport,
			"-l",
			"unknown_user",
			"127.0.0.1",
			"echo test",
		)
		if err != nil {
			t.Errorf("failed to start ssh to piper, %v", err)
		}

		defer killCmd(c)

		enterPassword(stdin, stdout, "wrongpass")
		enterPassword(stdin, stdout, "wrongpass")
		enterPassword(stdin, stdout, "wrongpass")

		// The command should fail (exit with non-zero)
		err = c.Wait()
		if err == nil {
			t.Error("expected authentication to fail for unknown user, but it succeeded")
		}
	})

	t.Run("noauth_method", func(t *testing.T) {
		randtext := uuid.New().String()
		targetfile := uuid.New().String()

		c, _, _, err := runCmd(
			"ssh",
			"-v",
			"-o",
			"StrictHostKeyChecking=no",
			"-o",
			"UserKnownHostsFile=/dev/null",
			"-o",
			"PreferredAuthentications=none",
			"-p",
			piperport,
			"-l",
			"lua_noauth_user",
			"127.0.0.1",
			fmt.Sprintf(`sh -c "echo -n %v > /shared/%v"`, randtext, targetfile),
		)
		if err != nil {
			t.Errorf("failed to ssh to piper, %v", err)
		}

		defer killCmd(c)

		// Wait for command to complete
		err = c.Wait()
		if err != nil {
			t.Errorf("ssh command failed: %v", err)
		}

		time.Sleep(time.Second) // wait for file flush

		checkSharedFileContent(t, targetfile, randtext)
	})

	t.Run("publickey_auth", func(t *testing.T) {
		randtext := uuid.New().String()
		targetfile := uuid.New().String()

		// Generate a keypair for client authentication
		clientKeyPath := path.Join(luadir, "client_key")
		if err := runCmdAndWait("rm", "-f", clientKeyPath); err != nil {
			t.Errorf("failed to remove client key: %v", err)
		}

		if err := runCmdAndWait(
			"ssh-keygen",
			"-N",
			"",
			"-f",
			clientKeyPath,
		); err != nil {
			t.Errorf("failed to generate client key: %v", err)
		}

		c, _, _, err := runCmd(
			"ssh",
			"-v",
			"-o",
			"StrictHostKeyChecking=no",
			"-o",
			"UserKnownHostsFile=/dev/null",
			"-o",
			"PreferredAuthentications=publickey",
			"-i",
			clientKeyPath,
			"-p",
			piperport,
			"-l",
			"lua_publickey_user",
			"127.0.0.1",
			fmt.Sprintf(`sh -c "echo -n %v > /shared/%v"`, randtext, targetfile),
		)
		if err != nil {
			t.Errorf("failed to ssh to piper, %v", err)
		}

		defer killCmd(c)

		// Wait for command to complete
		err = c.Wait()
		if err != nil {
			t.Errorf("ssh command failed: %v", err)
		}

		time.Sleep(time.Second) // wait for file flush

		checkSharedFileContent(t, targetfile, randtext)
	})

	t.Run("keyboard_interactive", func(t *testing.T) {
		randtext := uuid.New().String()
		targetfile := uuid.New().String()

		c, stdin, stdout, err := runCmd(
			"ssh",
			"-v",
			"-o",
			"StrictHostKeyChecking=no",
			"-o",
			"UserKnownHostsFile=/dev/null",
			"-o",
			"PreferredAuthentications=keyboard-interactive",
			"-p",
			piperport,
			"-l",
			"lua_kbdint_user",
			"127.0.0.1",
			fmt.Sprintf(`sh -c "echo -n %v > /shared/%v"`, randtext, targetfile),
		)
		if err != nil {
			t.Errorf("failed to ssh to piper, %v", err)
		}

		defer killCmd(c)

		// Respond to the keyboard-interactive challenge
		waitForStdoutContains(stdout, "Response:", func(_ string) {
			stdin.Write([]byte("test_response\n"))
		})

		// Wait for command to complete
		err = c.Wait()
		if err != nil {
			t.Errorf("ssh command failed: %v", err)
		}

		time.Sleep(time.Second) // wait for file flush

		checkSharedFileContent(t, targetfile, randtext)
	})

	t.Run("keyboard_interactive_does_not_block_password", func(t *testing.T) {
		kbdClient, kbdStdin, kbdStdout, err := runCmd(
			"ssh",
			"-v",
			"-o",
			"StrictHostKeyChecking=no",
			"-o",
			"UserKnownHostsFile=/dev/null",
			"-o",
			"PreferredAuthentications=keyboard-interactive",
			"-p",
			piperport,
			"-l",
			"lua_kbdint_user",
			"127.0.0.1",
			"true",
		)
		if err != nil {
			t.Fatalf("failed to start keyboard-interactive ssh client: %v", err)
		}
		defer killCmd(kbdClient)

		waitForStdoutContains(kbdStdout, "Response:", func(string) {})

		randtext := uuid.New().String()
		targetfile := uuid.New().String()
		passwordClient, passwordStdin, passwordStdout, err := runCmd(
			"ssh",
			"-v",
			"-o",
			"StrictHostKeyChecking=no",
			"-o",
			"UserKnownHostsFile=/dev/null",
			"-o",
			"PreferredAuthentications=password",
			"-p",
			piperport,
			"-l",
			"lua_password_simple",
			"127.0.0.1",
			fmt.Sprintf(`sh -c "echo -n %v > /shared/%v"`, randtext, targetfile),
		)
		if err != nil {
			t.Fatalf("failed to start password ssh client: %v", err)
		}
		defer killCmd(passwordClient)

		enterPassword(passwordStdin, passwordStdout, "pass")
		if err := passwordClient.Wait(); err != nil {
			t.Fatalf("password ssh command failed: %v", err)
		}
		time.Sleep(time.Second) // wait for file flush
		checkSharedFileContent(t, targetfile, randtext)

		if _, err := fmt.Fprintln(kbdStdin, "test_response"); err != nil {
			t.Fatalf("failed to answer keyboard-interactive challenge: %v", err)
		}
		if err := kbdClient.Wait(); err != nil {
			t.Fatalf("keyboard-interactive ssh command failed: %v", err)
		}
	})

	t.Run("new_connection_block", func(t *testing.T) {
		blockScript := `
function sshpiper_on_new_connection(conn)
    return "blocked by test script"
end
`

		blockScriptPath := path.Join(luadir, "block.lua")
		if err := os.WriteFile(blockScriptPath, []byte(blockScript), 0o644); err != nil {
			t.Fatalf("failed to write block script: %v", err)
		}

		blockAddr, blockPort := nextAvailablePiperAddress()
		piper, _, stdout, err := runCmd("/sshpiperd/sshpiperd",
			"-p",
			blockPort,
			"/sshpiperd/plugins/lua",
			"--script",
			blockScriptPath,
		)
		if err != nil {
			t.Fatalf("failed to run sshpiperd for block test: %v", err)
		}
		defer killCmd(piper)

		waitForEndpointReady(blockAddr)

		c, _, _, err := runCmd(
			"ssh",
			"-v",
			"-o",
			"StrictHostKeyChecking=no",
			"-o",
			"UserKnownHostsFile=/dev/null",
			"-p",
			blockPort,
			"-l",
			"anyuser",
			"127.0.0.1",
			"true",
		)
		if err != nil {
			t.Fatalf("failed to start ssh: %v", err)
		}
		defer killCmd(c)

		err = c.Wait()

		if err == nil {
			t.Fatalf("blocked connection should fail, but ssh exited successfully")
		}

		waitForStdoutContains(stdout, "blocked by test script", func(_ string) {})
	})

	t.Run("auth_method_switch", func(t *testing.T) {
		script := `
failure_count = 0
function sshpiper_on_new_connection(conn)
    return true
end
function sshpiper_on_next_auth_methods(conn)
    if failure_count > 0 then
        return {"password"}
    end
    return {"publickey"}
end
function sshpiper_on_upstream_auth_failure(conn, method, err, allowed)
    failure_count = failure_count + 1
end
function sshpiper_on_publickey(conn, key)
	return {
		host = "host-publickey:2222",
		username = "user",
		password = "pass",
	}
end
function sshpiper_on_password(conn, password)
    return {
        host = "host-password:2222",
        username = "user",
        password = "pass",
    }
end
`

		scriptPath := path.Join(luadir, "auth_switch.lua")
		if err := os.WriteFile(scriptPath, []byte(script), 0o644); err != nil {
			t.Fatalf("failed to write auth switch script: %v", err)
		}

		addr, port := nextAvailablePiperAddress()
		piper, _, _, err := runCmd("/sshpiperd/sshpiperd",
			"-p",
			port,
			"/sshpiperd/plugins/lua",
			"--script",
			scriptPath,
		)
		if err != nil {
			t.Fatalf("failed to run sshpiperd: %v", err)
		}
		defer killCmd(piper)
		waitForEndpointReady(addr)

		randtext := uuid.New().String()
		targetfile := uuid.New().String()

		clientKeyPath := path.Join(luadir, "auth_switch_client_key")
		if err := runCmdAndWait("rm", "-f", clientKeyPath); err != nil {
			t.Fatalf("failed to remove client key: %v", err)
		}

		if err := runCmdAndWait(
			"ssh-keygen",
			"-N",
			"",
			"-f",
			clientKeyPath,
		); err != nil {
			t.Fatalf("failed to generate client key: %v", err)
		}

		c, stdin, stdout, err := runCmd(
			"ssh",
			"-v",
			"-o", "StrictHostKeyChecking=no",
			"-o", "UserKnownHostsFile=/dev/null",
			"-o", "PreferredAuthentications=publickey,password",
			"-i", clientKeyPath,
			"-p", port,
			"-l", "banner_switch_user",
			"127.0.0.1",
			fmt.Sprintf(`sh -c "echo -n %v > /shared/%v"`, randtext, targetfile),
		)
		if err != nil {
			t.Fatalf("failed to start ssh: %v", err)
		}
		defer killCmd(c)

		enterPassword(stdin, stdout, "pass")

		if err := c.Wait(); err != nil {
			t.Fatalf("ssh command failed: %v", err)
		}

		time.Sleep(time.Second)
		checkSharedFileContent(t, targetfile, randtext)
	})

	t.Run("banner_message", func(t *testing.T) {
		script := `
function sshpiper_on_new_connection(conn)
    return true
end
function sshpiper_on_banner(conn)
    return "lua banner hello"
end
function sshpiper_on_password(conn, password)
    return {
        host = "host-password:2222",
        username = "user",
        password = "pass",
    }
end
`

		scriptPath := path.Join(luadir, "banner_only.lua")
		if err := os.WriteFile(scriptPath, []byte(script), 0o644); err != nil {
			t.Fatalf("failed to write banner script: %v", err)
		}

		addr, port := nextAvailablePiperAddress()
		piper, _, _, err := runCmd("/sshpiperd/sshpiperd",
			"-p",
			port,
			"/sshpiperd/plugins/lua",
			"--script",
			scriptPath,
		)
		if err != nil {
			t.Fatalf("failed to run sshpiperd: %v", err)
		}
		defer killCmd(piper)
		waitForEndpointReady(addr)

		randtext := uuid.New().String()
		targetfile := uuid.New().String()

		c, stdin, stdout, err := runCmd(
			"ssh",
			"-v",
			"-o", "StrictHostKeyChecking=no",
			"-o", "UserKnownHostsFile=/dev/null",
			"-o", "PreferredAuthentications=password",
			"-p", port,
			"-l", "banner_user",
			"127.0.0.1",
			fmt.Sprintf(`sh -c "echo -n %v > /shared/%v"`, randtext, targetfile),
		)
		if err != nil {
			t.Fatalf("failed to start ssh: %v", err)
		}
		defer killCmd(c)

		waitForStdoutContains(stdout, "lua banner hello", func(_ string) {})
		time.Sleep(2 * time.Second)
		_, _ = fmt.Fprintf(stdin, "%v\n", "pass")

		if err := c.Wait(); err != nil {
			t.Fatalf("ssh command failed: %v", err)
		}

		time.Sleep(time.Second)
		checkSharedFileContent(t, targetfile, randtext)
	})

	t.Run("verify_hostkey_rejects", func(t *testing.T) {
		script := `
function sshpiper_on_new_connection(conn)
    return true
end
function sshpiper_on_password(conn, password)
    return {
        host = "host-password:2222",
        username = "user",
        password = "pass",
    }
end
function sshpiper_on_verify_hostkey(conn, hostname, netaddr, key)
    return false, "verify blocked"
end
`

		scriptPath := path.Join(luadir, "verify_reject.lua")
		if err := os.WriteFile(scriptPath, []byte(script), 0o644); err != nil {
			t.Fatalf("failed to write verify script: %v", err)
		}

		addr, port := nextAvailablePiperAddress()
		piper, _, piperstdout, err := runCmd("/sshpiperd/sshpiperd",
			"-p",
			port,
			"/sshpiperd/plugins/lua",
			"--script",
			scriptPath,
		)
		if err != nil {
			t.Fatalf("failed to run sshpiperd: %v", err)
		}
		defer killCmd(piper)
		waitForEndpointReady(addr)

		c, stdin, stdout, err := runCmd(
			"ssh",
			"-v",
			"-o", "StrictHostKeyChecking=no",
			"-o", "UserKnownHostsFile=/dev/null",
			"-o", "PreferredAuthentications=password",
			"-o", "NumberOfPasswordPrompts=1",
			"-p", port,
			"-l", "verify_user",
			"127.0.0.1",
			"true",
		)
		if err != nil {
			t.Fatalf("failed to start ssh: %v", err)
		}
		defer killCmd(c)

		enterPassword(stdin, stdout, "pass")

		err = c.Wait()
		if err == nil {
			t.Fatalf("verify hostkey rejection should fail ssh")
		}

		waitForStdoutContains(piperstdout, "verify blocked", func(_ string) {})
	})

	t.Run("verify_hostkey_accepts", func(t *testing.T) {
		script := `
function sshpiper_on_new_connection(conn)
    return true
end
function sshpiper_on_password(conn, password)
    return {
        host = "host-password:2222",
        username = "user",
        password = "pass",
    }
end
function sshpiper_on_verify_hostkey(conn, hostname, netaddr, key)
    return true
end
`
		scriptPath := path.Join(luadir, "verify_accept.lua")
		if err := os.WriteFile(scriptPath, []byte(script), 0o644); err != nil {
			t.Fatalf("failed to write verify script: %v", err)
		}

		addr, port := nextAvailablePiperAddress()
		piper, _, _, err := runCmd("/sshpiperd/sshpiperd",
			"-p", port,
			"/sshpiperd/plugins/lua",
			"--script", scriptPath,
		)
		if err != nil {
			t.Fatalf("failed to run sshpiperd: %v", err)
		}
		defer killCmd(piper)
		waitForEndpointReady(addr)

		randtext := uuid.New().String()
		targetfile := uuid.New().String()
		c, stdin, stdout, err := runCmd(
			"ssh",
			"-v",
			"-o", "StrictHostKeyChecking=no",
			"-o", "UserKnownHostsFile=/dev/null",
			"-o", "PreferredAuthentications=password",
			"-p", port,
			"-l", "verify_accept_user",
			"127.0.0.1",
			fmt.Sprintf(`sh -c "echo -n %v > /shared/%v"`, randtext, targetfile),
		)
		if err != nil {
			t.Fatalf("failed to start ssh: %v", err)
		}
		defer killCmd(c)

		enterPassword(stdin, stdout, "pass")

		if err := c.Wait(); err != nil {
			t.Fatalf("ssh should succeed when verify_hostkey returns true: %v", err)
		}

		time.Sleep(time.Second)
		checkSharedFileContent(t, targetfile, randtext)
	})

	t.Run("known_hosts_data_succeeds", func(t *testing.T) {
		knownHosts, err := runAndGetStdout("ssh-keyscan", "-p", "2222", "host-password")
		if err != nil {
			t.Fatalf("ssh-keyscan failed: %v", err)
		}

		script := fmt.Sprintf(`
function sshpiper_on_new_connection(conn)
    return true
end
function sshpiper_on_password(conn, password)
    return {
        host = "host-password:2222",
        username = "user",
        password = "pass",
        known_hosts_data = %q,
    }
end
`, string(knownHosts))

		scriptPath := path.Join(luadir, "known_hosts_ok.lua")
		if err := os.WriteFile(scriptPath, []byte(script), 0o644); err != nil {
			t.Fatalf("failed to write script: %v", err)
		}

		addr, port := nextAvailablePiperAddress()
		piper, _, _, err := runCmd("/sshpiperd/sshpiperd",
			"-p", port,
			"/sshpiperd/plugins/lua",
			"--script", scriptPath,
		)
		if err != nil {
			t.Fatalf("failed to run sshpiperd: %v", err)
		}
		defer killCmd(piper)
		waitForEndpointReady(addr)

		randtext := uuid.New().String()
		targetfile := uuid.New().String()
		c, stdin, stdout, err := runCmd(
			"ssh",
			"-v",
			"-o", "StrictHostKeyChecking=no",
			"-o", "UserKnownHostsFile=/dev/null",
			"-o", "PreferredAuthentications=password",
			"-p", port,
			"-l", "known_hosts_user",
			"-o", "NumberOfPasswordPrompts=1",
			"127.0.0.1",
			fmt.Sprintf(`sh -c "echo -n %v > /shared/%v"`, randtext, targetfile),
		)
		if err != nil {
			t.Fatalf("failed to start ssh: %v", err)
		}
		defer killCmd(c)

		enterPassword(stdin, stdout, "pass")

		if err := c.Wait(); err != nil {
			t.Fatalf("ssh should succeed when known_hosts_data matches upstream: %v", err)
		}

		time.Sleep(time.Second)
		checkSharedFileContent(t, targetfile, randtext)
	})

	t.Run("known_hosts_data_mismatch", func(t *testing.T) {
		// Intentionally wrong host key (github.com's ed25519 key) to force
		// the daemon's known_hosts verifier to reject the upstream key.
		bogusKnownHosts := "host-password ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl\n"

		script := fmt.Sprintf(`
function sshpiper_on_new_connection(conn)
    return true
end
function sshpiper_on_password(conn, password)
    return {
        host = "host-password:2222",
        username = "user",
        password = "pass",
        known_hosts_data = %q,
    }
end
`, bogusKnownHosts)

		scriptPath := path.Join(luadir, "known_hosts_bad.lua")
		if err := os.WriteFile(scriptPath, []byte(script), 0o644); err != nil {
			t.Fatalf("failed to write script: %v", err)
		}

		addr, port := nextAvailablePiperAddress()
		piper, _, _, err := runCmd("/sshpiperd/sshpiperd",
			"-p", port,
			"/sshpiperd/plugins/lua",
			"--script", scriptPath,
		)
		if err != nil {
			t.Fatalf("failed to run sshpiperd: %v", err)
		}
		defer killCmd(piper)
		waitForEndpointReady(addr)

		c, stdin, stdout, err := runCmd(
			"ssh",
			"-v",
			"-o", "StrictHostKeyChecking=no",
			"-o", "UserKnownHostsFile=/dev/null",
			"-o", "PreferredAuthentications=password",
			"-o", "NumberOfPasswordPrompts=1",
			"-p", port,
			"-l", "known_hosts_mismatch_user",
			"127.0.0.1",
			"true",
		)
		if err != nil {
			t.Fatalf("failed to start ssh: %v", err)
		}
		defer killCmd(c)

		enterPassword(stdin, stdout, "pass")

		if err := c.Wait(); err == nil {
			t.Fatalf("expected ssh to fail due to upstream host key mismatch, but it succeeded")
		}
	})

	t.Run("env_injection", func(t *testing.T) {
		script := `
function sshpiper_on_new_connection(conn)
    return true
end
function sshpiper_on_password(conn, password)
    return {
        host = "host-password:2222",
        username = "user",
        password = "pass",
        env = {
            SSHPIPER_JOBID = "slurm-job-42",
            SSHPIPER_RANK = "0",
        },
    }
end
`
		scriptPath := path.Join(luadir, "env_injection.lua")
		if err := os.WriteFile(scriptPath, []byte(script), 0o644); err != nil {
			t.Fatalf("failed to write script: %v", err)
		}

		addr, port := nextAvailablePiperAddress()
		piper, _, _, err := runCmd("/sshpiperd/sshpiperd",
			"-p", port,
			"/sshpiperd/plugins/lua",
			"--script", scriptPath,
		)
		if err != nil {
			t.Fatalf("failed to run sshpiperd: %v", err)
		}
		defer killCmd(piper)
		waitForEndpointReady(addr)

		randtext := uuid.New().String()
		targetfile := uuid.New().String()
		// Run a command on the upstream that prints the injected env
		// vars into a shared file the testrunner can read.
		c, stdin, stdout, err := runCmd(
			"ssh",
			"-v",
			"-o", "StrictHostKeyChecking=no",
			"-o", "UserKnownHostsFile=/dev/null",
			"-o", "PreferredAuthentications=password",
			"-p", port,
			"-l", "env_injection_user",
			"127.0.0.1",
			fmt.Sprintf(`sh -c "echo -n %v:$SSHPIPER_JOBID:$SSHPIPER_RANK > /shared/%v"`, randtext, targetfile),
		)
		if err != nil {
			t.Fatalf("failed to start ssh: %v", err)
		}
		defer killCmd(c)

		enterPassword(stdin, stdout, "pass")

		if err := c.Wait(); err != nil {
			t.Fatalf("ssh should succeed: %v", err)
		}

		time.Sleep(time.Second)
		want := fmt.Sprintf("%s:slurm-job-42:0", randtext)
		checkSharedFileContent(t, targetfile, want)
	})

	t.Run("env_injection_cli_flag", func(t *testing.T) {
		// Plugin sets SSHPIPER_REGION and SSHPIPER_PLUGIN_ONLY.
		// CLI --inject-env supplies SSHPIPER_REGION (must be overridden
		// by plugin), SSHPIPER_GLOBAL (only on CLI), and a second pair
		// SSHPIPER_TIER (only on CLI) — verifying both that the flag is
		// repeatable and that plugin-provided env wins on collision.
		script := `
function sshpiper_on_password(conn, password)
    return {
        host = "host-password:2222",
        username = "user",
        password = "pass",
        env = {
            SSHPIPER_REGION = "from-plugin",
            SSHPIPER_PLUGIN_ONLY = "yes",
        },
    }
end
`
		scriptPath := path.Join(luadir, "env_injection_cli_flag.lua")
		if err := os.WriteFile(scriptPath, []byte(script), 0o644); err != nil {
			t.Fatalf("failed to write script: %v", err)
		}

		addr, port := nextAvailablePiperAddress()
		piper, _, _, err := runCmd("/sshpiperd/sshpiperd",
			"-p", port,
			"--inject-env", "SSHPIPER_GLOBAL=hello",
			"--inject-env", "SSHPIPER_TIER=prod",
			"--inject-env", "SSHPIPER_REGION=from-cli",
			"/sshpiperd/plugins/lua",
			"--script", scriptPath,
		)
		if err != nil {
			t.Fatalf("failed to run sshpiperd: %v", err)
		}
		defer killCmd(piper)
		waitForEndpointReady(addr)

		randtext := uuid.New().String()
		targetfile := uuid.New().String()
		c, stdin, stdout, err := runCmd(
			"ssh",
			"-v",
			"-o", "StrictHostKeyChecking=no",
			"-o", "UserKnownHostsFile=/dev/null",
			"-o", "PreferredAuthentications=password",
			"-p", port,
			"-l", "env_injection_cli_user",
			"127.0.0.1",
			fmt.Sprintf(`sh -c "echo -n %v:$SSHPIPER_GLOBAL:$SSHPIPER_TIER:$SSHPIPER_REGION:$SSHPIPER_PLUGIN_ONLY > /shared/%v"`, randtext, targetfile),
		)
		if err != nil {
			t.Fatalf("failed to start ssh: %v", err)
		}
		defer killCmd(c)

		enterPassword(stdin, stdout, "pass")

		if err := c.Wait(); err != nil {
			t.Fatalf("ssh should succeed: %v", err)
		}

		time.Sleep(time.Second)
		// SSHPIPER_REGION must be "from-plugin" (plugin wins).
		want := fmt.Sprintf("%s:hello:prod:from-plugin:yes", randtext)
		checkSharedFileContent(t, targetfile, want)
	})
}
