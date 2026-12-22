//go:build full || e2e

package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"

	"github.com/tg123/sshpiper/libplugin"
	lua "github.com/yuin/gopher-lua"
)

const (
	luaModulePattern     = "?.lua"
	luaModuleInitPattern = "?/init.lua"
	maxIdleLuaStates     = 32
)

type luaPlugin struct {
	ScriptPath  string
	SearchPath  string
	statePool   *luaStatePool
	sharedState *lua.LState
	stateMu     sync.Mutex
	mu          sync.RWMutex       // protects script reloading
	reloadMu    sync.Mutex         // prevents concurrent reloads
	cancelFunc  context.CancelFunc // for cleanup
}

type luaStatePool struct {
	mu     sync.Mutex
	states []*lua.LState
}

func (p *luaStatePool) get() *lua.LState {
	p.mu.Lock()
	defer p.mu.Unlock()

	if len(p.states) == 0 {
		return nil
	}

	last := len(p.states) - 1
	L := p.states[last]
	p.states[last] = nil
	p.states = p.states[:last]
	return L
}

func (p *luaStatePool) put(L *lua.LState) bool {
	p.mu.Lock()
	defer p.mu.Unlock()

	if len(p.states) >= maxIdleLuaStates {
		return false
	}
	p.states = append(p.states, L)
	return true
}

func (p *luaStatePool) close() {
	p.mu.Lock()
	states := p.states
	p.states = nil
	p.mu.Unlock()

	for _, L := range states {
		L.Close()
	}
}

func (p *luaStatePool) len() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return len(p.states)
}

func newLuaPlugin() *luaPlugin {
	return &luaPlugin{}
}

// CreateConfig creates the SSH Piper plugin configuration
func (p *luaPlugin) CreateConfig() (*libplugin.SshPiperPluginConfig, error) {
	// Validate the script exists
	if _, err := os.Stat(p.ScriptPath); err != nil {
		return nil, fmt.Errorf("lua script not found: %w", err)
	}

	// Prime a lua state so we can detect which callbacks exist before
	// wiring them. This lets callbacks be truly optional.
	prime, err := p.newStateWithScriptPath(p.ScriptPath)
	if err != nil {
		return nil, fmt.Errorf("failed to load lua script: %w", err)
	}

	// Discover which callback functions are present in the script.
	checkFn := func(name string) bool {
		if fn, ok := prime.GetGlobal(name).(*lua.LFunction); ok && fn != nil {
			return true
		}
		return false
	}

	config := &libplugin.SshPiperPluginConfig{}

	callbacks := []struct {
		name   string
		assign func()
	}{
		{"sshpiper_on_noauth", func() { config.NoClientAuthCallback = p.handleNoAuth }},
		{"sshpiper_on_password", func() { config.PasswordCallback = p.handlePassword }},
		{"sshpiper_on_publickey", func() { config.PublicKeyCallback = p.handlePublicKey }},
		{"sshpiper_on_keyboard_interactive", func() { config.KeyboardInteractiveCallback = p.handleKeyboardInteractive }},
		{"sshpiper_on_new_connection", func() { config.NewConnectionCallback = p.handleNewConnection }},
		{"sshpiper_on_next_auth_methods", func() { config.NextAuthMethodsCallback = p.handleNextAuthMethods }},
		{"sshpiper_on_upstream_auth_failure", func() { config.UpstreamAuthFailureCallback = p.handleUpstreamAuthFailure }},
		{"sshpiper_on_banner", func() { config.BannerCallback = p.handleBanner }},
		{"sshpiper_on_verify_hostkey", func() { config.VerifyHostKeyCallback = p.handleVerifyHostKey }},
		{"sshpiper_on_pipe_create_error", func() { config.PipeCreateErrorCallback = p.handlePipeCreateError }},
		{"sshpiper_on_pipe_start", func() { config.PipeStartCallback = p.handlePipeStart }},
		{"sshpiper_on_pipe_error", func() { config.PipeErrorCallback = p.handlePipeError }},
	}

	hasAnyCallback := false
	names := make([]string, 0, len(callbacks))

	for _, cb := range callbacks {
		names = append(names, cb.name)

		if checkFn(cb.name) {
			hasAnyCallback = true
			cb.assign()
		}
	}

	// Ensure at least one callback is defined
	if !hasAnyCallback {
		prime.Close()
		return nil, fmt.Errorf("no callbacks defined in Lua script (must define at least one of: %s)", strings.Join(names, ", "))
	}

	// Keep the primed state for shared callbacks and initialize isolated states
	// for keyboard-interactive callbacks.
	p.initPool()

	// Reuse the primed state so globals (counters, etc.) stay consistent
	// across callbacks.
	p.sharedState = prime

	return config, nil
}

// getLuaState gets the shared Lua state for callbacks that do not wait on the client.
func (p *luaPlugin) getLuaState() (*lua.LState, error) {
	p.stateMu.Lock()
	if p.sharedState != nil {
		return p.sharedState, nil
	}
	p.stateMu.Unlock()

	_, L, err := p.getPooledLuaState()
	return L, err
}

// putLuaState releases a state acquired by getLuaState.
func (p *luaPlugin) putLuaState(L *lua.LState) {
	if p.sharedState != nil {
		p.stateMu.Unlock()
		return
	}
	L.Close()
}

func (p *luaPlugin) getPooledLuaState() (*luaStatePool, *lua.LState, error) {
	p.mu.RLock()
	pool := p.statePool
	scriptPath := p.ScriptPath
	if pool == nil {
		p.mu.RUnlock()
		return nil, nil, fmt.Errorf("lua state pool is not initialized")
	}
	L := pool.get()
	p.mu.RUnlock()

	if L != nil {
		return pool, L, nil
	}

	L, err := p.newStateWithScriptPath(scriptPath)
	if err != nil {
		return nil, nil, fmt.Errorf("failed to create Lua state: %w", err)
	}
	return pool, L, nil
}

func (p *luaPlugin) putPooledLuaState(pool *luaStatePool, L *lua.LState, reusable bool) {
	p.mu.RLock()
	defer p.mu.RUnlock()

	if reusable && pool == p.statePool {
		if pool.put(L) {
			return
		}
	}
	L.Close()
}

// redirectPrint redirects Lua print() to Go log.Info
func (p *luaPlugin) redirectPrint(L *lua.LState) {
	L.SetGlobal("print", L.NewFunction(func(L *lua.LState) int {
		top := L.GetTop()
		str := ""
		for i := 1; i <= top; i++ {
			if i > 1 {
				str += "\t"
			}
			str += L.CheckAny(i).String()
		}
		slog.Info(str)
		return 0
	}))
}

// initPool initializes the pool used by keyboard-interactive callbacks.
func (p *luaPlugin) initPool() {
	p.statePool = &luaStatePool{}
}

// reloadScript reloads the Lua script and retires the current state pool.
func (p *luaPlugin) reloadScript() error {
	p.reloadMu.Lock()
	defer p.reloadMu.Unlock()

	p.mu.Lock()
	defer p.mu.Unlock()

	// Validate the script still exists
	if _, err := os.Stat(p.ScriptPath); err != nil {
		return fmt.Errorf("lua script not found: %w", err)
	}

	// Test load the script to ensure it's valid before draining the pool
	testState, err := p.newStateWithScriptPath(p.ScriptPath)
	if err != nil {
		return fmt.Errorf("failed to reload lua script: %w", err)
	}
	defer testState.Close()

	// Drain the old pool by creating a new one
	oldPool := p.statePool
	p.initPool()

	if oldPool != nil {
		oldPool.close()
	}

	slog.Info("lua script reloaded successfully")
	return nil
}

// injectLogFunction injects a logging function into the Lua environment
func (p *luaPlugin) injectLogFunction(L *lua.LState) {
	logFn := L.NewFunction(func(L *lua.LState) int {
		level := L.CheckString(1)
		message := L.CheckString(2)

		switch level {
		case "debug":
			slog.Debug(message)
		case "info":
			slog.Info(message)
		case "warn":
			slog.Warn(message)
		case "error":
			slog.Error(message)
		default:
			slog.Info(message)
		}

		return 0
	})
	L.SetGlobal("sshpiper_log", logFn)
}

func (p *luaPlugin) setLuaSearchPath(L *lua.LState, scriptPath string) {
	pkg, ok := L.GetGlobal("package").(*lua.LTable)
	if !ok {
		return
	}

	currentPath := ""
	if cur, ok := pkg.RawGetString("path").(lua.LString); ok {
		currentPath = string(cur)
	}

	var scriptPaths []string
	var customPaths []string

	if p.SearchPath != "" {
		for _, entry := range strings.Split(p.SearchPath, ";") {
			entry = strings.TrimSpace(entry)
			if entry != "" {
				entry = filepath.ToSlash(entry)
				customPaths = append(customPaths, entry)
			}
		}
	}

	if scriptPath != "" {
		dir := filepath.ToSlash(filepath.Dir(scriptPath))
		scriptPaths = append(scriptPaths,
			fmt.Sprintf("%s/%s", dir, luaModulePattern),
			fmt.Sprintf("%s/%s", dir, luaModuleInitPattern),
		)
	}

	if len(scriptPaths) == 0 && len(customPaths) == 0 {
		return
	}

	allPaths := make([]string, 0, len(scriptPaths)+len(customPaths)+1)

	// Prefer modules colocated with the script, then user-specified paths, then defaults.
	allPaths = append(allPaths, scriptPaths...)
	allPaths = append(allPaths, customPaths...)
	if currentPath != "" {
		allPaths = append(allPaths, currentPath)
	}

	pkg.RawSetString("path", lua.LString(strings.Join(allPaths, ";")))
}

// newStateWithScriptPath creates a fresh Lua state, applies search paths, wires logging, and loads the provided script.
func (p *luaPlugin) newStateWithScriptPath(scriptPath string) (*lua.LState, error) {
	L := lua.NewState()
	p.redirectPrint(L)
	p.injectLogFunction(L)
	p.setLuaSearchPath(L, scriptPath)

	if err := L.DoFile(scriptPath); err != nil {
		L.Close()
		return nil, err
	}

	return L, nil
}

// createConnTable creates a Lua table with connection metadata
func (p *luaPlugin) createConnTable(L *lua.LState, conn libplugin.ConnMetadata) *lua.LTable {
	connTable := L.NewTable()
	L.SetField(connTable, "sshpiper_user", lua.LString(conn.User()))
	L.SetField(connTable, "sshpiper_remote_addr", lua.LString(conn.RemoteAddr()))
	L.SetField(connTable, "sshpiper_unique_id", lua.LString(conn.UniqueID()))
	return connTable
}

func (p *luaPlugin) handleNewConnection(conn libplugin.ConnMetadata) error {
	L, err := p.getLuaState()
	if err != nil {
		return err
	}
	defer p.putLuaState(L)

	connTable := p.createConnTable(L, conn)

	fn := L.GetGlobal("sshpiper_on_new_connection")
	if fn == lua.LNil {
		return fmt.Errorf("sshpiper_on_new_connection function not defined in Lua script")
	}

	if err := L.CallByParam(lua.P{
		Fn:      fn,
		NRet:    1,
		Protect: true,
	}, connTable); err != nil {
		return fmt.Errorf("lua error in sshpiper_on_new_connection: %w", err)
	}

	ret := L.Get(-1)
	L.Pop(1)

	if ret == lua.LNil {
		return nil
	}

	switch v := ret.(type) {
	case lua.LBool:
		if bool(v) {
			return nil
		}
		return fmt.Errorf("connection rejected")
	case lua.LString:
		msg := string(v)
		if msg == "" {
			msg = "connection rejected"
		}
		return errors.New(msg)
	}

	return fmt.Errorf("unexpected return type from sshpiper_on_new_connection: %s", ret.Type())
}

func (p *luaPlugin) handleNextAuthMethods(conn libplugin.ConnMetadata) ([]string, error) {
	L, err := p.getLuaState()
	if err != nil {
		return nil, err
	}
	defer p.putLuaState(L)

	connTable := p.createConnTable(L, conn)

	fn := L.GetGlobal("sshpiper_on_next_auth_methods")
	if fn == lua.LNil {
		return nil, fmt.Errorf("sshpiper_on_next_auth_methods function not defined in Lua script")
	}

	if err := L.CallByParam(lua.P{
		Fn:      fn,
		NRet:    1,
		Protect: true,
	}, connTable); err != nil {
		return nil, fmt.Errorf("lua error in sshpiper_on_next_auth_methods: %w", err)
	}

	ret := L.Get(-1)
	L.Pop(1)

	tbl, ok := ret.(*lua.LTable)
	if !ok {
		return nil, fmt.Errorf("expected table return value, got %s", ret.Type())
	}

	var methods []string
	for i := 1; ; i++ {
		value := tbl.RawGetInt(i)
		if value == lua.LNil {
			break
		}

		v, ok := value.(lua.LString)
		if !ok {
			return nil, fmt.Errorf("expected auth method name as string, got %s", value.Type())
		}

		methods = append(methods, string(v))
	}

	return methods, nil
}

// handlePassword is called when a user tries to authenticate with a password
func (p *luaPlugin) handlePassword(conn libplugin.ConnMetadata, password []byte) (*libplugin.Upstream, error) {
	L, err := p.getLuaState()
	if err != nil {
		return nil, err
	}
	defer p.putLuaState(L)

	// Create a table with connection metadata
	connTable := p.createConnTable(L, conn)

	// Check if the function exists
	fn := L.GetGlobal("sshpiper_on_password")
	if fn == lua.LNil {
		return nil, fmt.Errorf("sshpiper_on_password function not defined in Lua script")
	}

	// Call the sshpiper_on_password function
	if err := L.CallByParam(lua.P{
		Fn:      fn,
		NRet:    1,
		Protect: true,
	}, connTable, lua.LString(password)); err != nil {
		return nil, fmt.Errorf("lua error in sshpiper_on_password: %w", err)
	}

	// Get the return value
	ret := L.Get(-1)
	L.Pop(1)

	if ret == lua.LNil {
		return nil, fmt.Errorf("authentication failed: no upstream returned")
	}

	upstream, err := p.parseUpstreamTable(L, ret, conn, password)
	if err != nil {
		return nil, err
	}

	slog.Info("routing user", "user", conn.User(), "upstream", upstream.Uri)
	return upstream, nil
}

// handlePublicKey is called when a user tries to authenticate with a public key
func (p *luaPlugin) handlePublicKey(conn libplugin.ConnMetadata, key []byte) (*libplugin.Upstream, error) {
	L, err := p.getLuaState()
	if err != nil {
		return nil, err
	}
	defer p.putLuaState(L)

	// Create a table with connection metadata
	connTable := p.createConnTable(L, conn)

	// Check if the function exists
	fn := L.GetGlobal("sshpiper_on_publickey")
	if fn == lua.LNil {
		return nil, fmt.Errorf("sshpiper_on_publickey function not defined in Lua script")
	}

	// Call the sshpiper_on_publickey function
	if err := L.CallByParam(lua.P{
		Fn:      fn,
		NRet:    1,
		Protect: true,
	}, connTable, lua.LString(key)); err != nil {
		return nil, fmt.Errorf("lua error in sshpiper_on_publickey: %w", err)
	}

	// Get the return value
	ret := L.Get(-1)
	L.Pop(1)

	if ret == lua.LNil {
		return nil, fmt.Errorf("authentication failed: no upstream returned")
	}

	upstream, err := p.parseUpstreamTable(L, ret, conn, nil)
	if err != nil {
		return nil, err
	}

	slog.Info("routing user", "user", conn.User(), "upstream", upstream.Uri)
	return upstream, nil
}

// parseUpstreamTable parses a Lua table into an Upstream struct
func (p *luaPlugin) parseUpstreamTable(L *lua.LState, value lua.LValue, conn libplugin.ConnMetadata, password []byte) (*libplugin.Upstream, error) {
	table, ok := value.(*lua.LTable)
	if !ok {
		return nil, fmt.Errorf("expected table return value, got %s", value.Type())
	}

	// Extract host (required)
	hostVal := L.GetField(table, "host")
	if hostVal == lua.LNil {
		return nil, fmt.Errorf("host field is required in upstream table")
	}
	hostStr, ok := hostVal.(lua.LString)
	if !ok {
		return nil, fmt.Errorf("host must be a string")
	}

	// Parse host:port and create URI
	host, port, err := libplugin.SplitHostPortForSSH(string(hostStr))
	if err != nil {
		return nil, fmt.Errorf("invalid host:port format: %w", err)
	}

	// grpc plugin expects a URI with a transport scheme; default to tcp.
	upstream := &libplugin.Upstream{
		Uri: fmt.Sprintf("tcp://%s", net.JoinHostPort(host, strconv.Itoa(port))),
	}

	// Extract username (optional, defaults to connecting user)
	usernameVal := L.GetField(table, "username")
	if usernameVal != lua.LNil {
		if username, ok := usernameVal.(lua.LString); ok {
			upstream.UserName = string(username)
		}
	} else {
		// Use the connecting user's username as default
		upstream.UserName = conn.User()
	}

	// Optional known_hosts_data: raw OpenSSH known_hosts bytes used by the
	// daemon to verify the upstream host key. When the script defines
	// sshpiper_on_verify_hostkey, the daemon takes the RPC path and
	// known_hosts_data is ignored. Otherwise, leaving it unset disables
	// upstream host key verification.
	if knownHostsVal := L.GetField(table, "known_hosts_data"); knownHostsVal != lua.LNil {
		khStr, ok := knownHostsVal.(lua.LString)
		if !ok {
			return nil, fmt.Errorf("known_hosts_data must be a string")
		}
		upstream.KnownHostsData = []byte(khStr)
	}

	// Optional env: map of environment variables to inject into every
	// session channel opened on the upstream connection. Each pair is
	// sent as an SSH "env" channel-request after the upstream confirms
	// the channel open. The upstream sshd must accept the variable via
	// AcceptEnv for it to take effect.
	if envVal := L.GetField(table, "env"); envVal != lua.LNil {
		envTbl, ok := envVal.(*lua.LTable)
		if !ok {
			return nil, fmt.Errorf("env must be a table")
		}
		env := make(map[string]string)
		var perr error
		envTbl.ForEach(func(k, v lua.LValue) {
			if perr != nil {
				return
			}
			ks, ok := k.(lua.LString)
			if !ok {
				perr = fmt.Errorf("env keys must be strings, got %s", k.Type())
				return
			}
			vs, ok := v.(lua.LString)
			if !ok {
				perr = fmt.Errorf("env value for %q must be a string, got %s", string(ks), v.Type())
				return
			}
			env[string(ks)] = string(vs)
		})
		if perr != nil {
			return nil, perr
		}
		if len(env) > 0 {
			upstream.Env = env
		}
	}

	// Handle authentication
	privateKeyDataVal := L.GetField(table, "private_key_data")

	if privateKeyDataVal != lua.LNil {
		// Use private key authentication
		if pkData, ok := privateKeyDataVal.(lua.LString); ok {
			privateKeyData := []byte(pkData)
			if len(privateKeyData) == 0 {
				return nil, fmt.Errorf("private key data is empty")
			}
			upstream.Auth = libplugin.CreatePrivateKeyAuth(privateKeyData, nil)
		} else {
			return nil, fmt.Errorf("private_key_data must be a string")
		}
	} else {
		// Use password authentication
		passwordVal := L.GetField(table, "password")
		if passwordVal != lua.LNil {
			if pwd, ok := passwordVal.(lua.LString); ok {
				upstream.Auth = libplugin.CreatePasswordAuth([]byte(pwd))
			}
		} else if password != nil {
			// Use the original password
			upstream.Auth = libplugin.CreatePasswordAuth(password)
		} else {
			return nil, fmt.Errorf("no authentication method specified")
		}
	}

	return upstream, nil
}

// handleNoAuth is called when a user tries no authentication
func (p *luaPlugin) handleNoAuth(conn libplugin.ConnMetadata) (*libplugin.Upstream, error) {
	L, err := p.getLuaState()
	if err != nil {
		return nil, err
	}
	if L != nil {
		defer p.putLuaState(L)
	}

	// Create a table with connection metadata
	connTable := p.createConnTable(L, conn)

	// Check if the function exists
	fn := L.GetGlobal("sshpiper_on_noauth")
	if fn == lua.LNil {
		return nil, fmt.Errorf("sshpiper_on_noauth function not defined in Lua script")
	}

	// Call the sshpiper_on_noauth function
	if err := L.CallByParam(lua.P{
		Fn:      fn,
		NRet:    1,
		Protect: true,
	}, connTable); err != nil {
		return nil, fmt.Errorf("lua error in sshpiper_on_noauth: %w", err)
	}

	// Get the return value
	ret := L.Get(-1)
	L.Pop(1)

	if ret == lua.LNil {
		return nil, fmt.Errorf("authentication failed: no upstream returned")
	}

	upstream, err := p.parseUpstreamTable(L, ret, conn, nil)
	if err != nil {
		return nil, err
	}

	slog.Info("routing user (noauth)", "user", conn.User(), "upstream", upstream.Uri)
	return upstream, nil
}

// handleKeyboardInteractive is called when a user tries keyboard-interactive authentication
func (p *luaPlugin) handleKeyboardInteractive(conn libplugin.ConnMetadata, client libplugin.KeyboardInteractiveChallenge) (*libplugin.Upstream, error) {
	pool, L, err := p.getPooledLuaState()
	if err != nil {
		return nil, err
	}
	reusable := false
	defer func() {
		p.putPooledLuaState(pool, L, reusable)
	}()

	// Create a table with connection metadata
	connTable := p.createConnTable(L, conn)

	// Create a challenge function that can be called from Lua
	challengeFn := L.NewFunction(func(L *lua.LState) int {
		user := L.CheckString(1)
		instruction := L.CheckString(2)
		question := L.CheckString(3)
		echo := L.CheckBool(4)

		answer, err := client(user, instruction, question, echo)
		if err != nil {
			L.Push(lua.LNil)
			L.Push(lua.LString(err.Error()))
			return 2
		}

		L.Push(lua.LString(answer))
		L.Push(lua.LNil)
		return 2
	})

	// Check if the function exists
	fn := L.GetGlobal("sshpiper_on_keyboard_interactive")
	if fn == lua.LNil {
		return nil, fmt.Errorf("sshpiper_on_keyboard_interactive function not defined in Lua script")
	}

	// Call the sshpiper_on_keyboard_interactive function
	if err := L.CallByParam(lua.P{
		Fn:      fn,
		NRet:    1,
		Protect: true,
	}, connTable, challengeFn); err != nil {
		return nil, fmt.Errorf("lua error in sshpiper_on_keyboard_interactive: %w", err)
	}

	// Get the return value
	ret := L.Get(-1)
	L.Pop(1)

	if ret == lua.LNil {
		return nil, fmt.Errorf("authentication failed: no upstream returned")
	}

	upstream, err := p.parseUpstreamTable(L, ret, conn, nil)
	if err != nil {
		return nil, err
	}

	reusable = true
	slog.Info("routing user (keyboard-interactive)", "user", conn.User(), "upstream", upstream.Uri)
	return upstream, nil
}

func (p *luaPlugin) handleUpstreamAuthFailure(conn libplugin.ConnMetadata, method string, callbackErr error, allowmethods []string) {
	L, err := p.getLuaState()
	if err != nil {
		slog.Error("failed to get lua state", "error", err)
		return
	}
	defer p.putLuaState(L)

	connTable := p.createConnTable(L, conn)
	allowedTable := L.NewTable()
	for _, m := range allowmethods {
		allowedTable.Append(lua.LString(m))
	}

	fn := L.GetGlobal("sshpiper_on_upstream_auth_failure")
	if fn == lua.LNil {
		slog.Error("sshpiper_on_upstream_auth_failure function not defined in Lua script")
		return
	}

	errMsg := ""
	if callbackErr != nil {
		errMsg = callbackErr.Error()
	}

	if err := L.CallByParam(lua.P{
		Fn:      fn,
		NRet:    0,
		Protect: true,
	}, connTable, lua.LString(method), lua.LString(errMsg), allowedTable); err != nil {
		slog.Error("lua error in sshpiper_on_upstream_auth_failure", "error", err)
	}
}

func (p *luaPlugin) handleBanner(conn libplugin.ConnMetadata) string {
	L, err := p.getLuaState()
	if err != nil {
		slog.Error("failed to get lua state", "error", err)
		return ""
	}
	defer p.putLuaState(L)

	connTable := p.createConnTable(L, conn)

	fn := L.GetGlobal("sshpiper_on_banner")
	if fn == lua.LNil {
		slog.Error("sshpiper_on_banner function not defined in Lua script")
		return ""
	}

	if err := L.CallByParam(lua.P{
		Fn:      fn,
		NRet:    1,
		Protect: true,
	}, connTable); err != nil {
		slog.Error("lua error in sshpiper_on_banner", "error", err)
		return ""
	}

	ret := L.Get(-1)
	L.Pop(1)

	if ret == lua.LNil {
		return ""
	}

	if v, ok := ret.(lua.LString); ok {
		return string(v)
	}

	slog.Error("unexpected return type from sshpiper_on_banner", "type", ret.Type())
	return ""
}

func (p *luaPlugin) handleVerifyHostKey(conn libplugin.ConnMetadata, hostname, netaddr string, key []byte) error {
	L, err := p.getLuaState()
	if err != nil {
		return err
	}
	defer p.putLuaState(L)

	connTable := p.createConnTable(L, conn)

	fn := L.GetGlobal("sshpiper_on_verify_hostkey")
	if fn == lua.LNil {
		return fmt.Errorf("sshpiper_on_verify_hostkey function not defined in Lua script")
	}

	if err := L.CallByParam(lua.P{
		Fn:      fn,
		NRet:    2,
		Protect: true,
	}, connTable, lua.LString(hostname), lua.LString(netaddr), lua.LString(string(key))); err != nil {
		return fmt.Errorf("lua error in sshpiper_on_verify_hostkey: %w", err)
	}

	result := L.Get(-2)
	luaErr := L.Get(-1)
	L.Pop(2)

	if luaErr != lua.LNil {
		if msg, ok := luaErr.(lua.LString); ok {
			if msg == "" {
				return fmt.Errorf("host key verification failed")
			}
			return errors.New(string(msg))
		}
		return fmt.Errorf("host key verification failed")
	}

	if v, ok := result.(lua.LBool); ok && bool(v) {
		return nil
	}

	return fmt.Errorf("host key verification failed")
}

func (p *luaPlugin) handlePipeCreateError(remoteAddr string, callbackErr error) {
	L, err := p.getLuaState()
	if err != nil {
		slog.Error("failed to get lua state", "error", err)
		return
	}
	defer p.putLuaState(L)

	fn := L.GetGlobal("sshpiper_on_pipe_create_error")
	if fn == lua.LNil {
		slog.Error("sshpiper_on_pipe_create_error function not defined in Lua script")
		return
	}

	errMsg := ""
	if callbackErr != nil {
		errMsg = callbackErr.Error()
	}

	if err := L.CallByParam(lua.P{
		Fn:      fn,
		NRet:    0,
		Protect: true,
	}, lua.LString(remoteAddr), lua.LString(errMsg)); err != nil {
		slog.Error("lua error in sshpiper_on_pipe_create_error", "error", err)
	}
}

func (p *luaPlugin) handlePipeStart(conn libplugin.ConnMetadata) {
	L, err := p.getLuaState()
	if err != nil {
		slog.Error("failed to get lua state", "error", err)
		return
	}
	defer p.putLuaState(L)

	connTable := p.createConnTable(L, conn)

	fn := L.GetGlobal("sshpiper_on_pipe_start")
	if fn == lua.LNil {
		slog.Error("sshpiper_on_pipe_start function not defined in Lua script")
		return
	}

	if err := L.CallByParam(lua.P{
		Fn:      fn,
		NRet:    0,
		Protect: true,
	}, connTable); err != nil {
		slog.Error("lua error in sshpiper_on_pipe_start", "error", err)
	}
}

func (p *luaPlugin) handlePipeError(conn libplugin.ConnMetadata, callbackErr error) {
	L, err := p.getLuaState()
	if err != nil {
		slog.Error("failed to get lua state", "error", err)
		return
	}
	defer p.putLuaState(L)

	connTable := p.createConnTable(L, conn)

	fn := L.GetGlobal("sshpiper_on_pipe_error")
	if fn == lua.LNil {
		slog.Error("sshpiper_on_pipe_error function not defined in Lua script")
		return
	}

	errMsg := ""
	if callbackErr != nil {
		errMsg = callbackErr.Error()
	}

	if err := L.CallByParam(lua.P{
		Fn:      fn,
		NRet:    0,
		Protect: true,
	}, connTable, lua.LString(errMsg)); err != nil {
		slog.Error("lua error in sshpiper_on_pipe_error", "error", err)
	}
}
