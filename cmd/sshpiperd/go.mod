module github.com/tg123/sshpiper/cmd/sshpiperd

go 1.27.0

// The forked golang.org/x/crypto (carrying sshpiper's PiperConfig/PiperConn API)
// is scoped to this module only. The root github.com/tg123/sshpiper module and
// every plugin under it build against upstream golang.org/x/crypto.
//
// For local development against an unreleased fork commit, create a (gitignored)
// go.work at the repo root that `use`s both `./cmd/sshpiperd` and your local
// checkout of github.com/tg123/sshpiper.crypto.
replace golang.org/x/crypto => github.com/tg123/sshpiper.crypto v0.60.0-sshpiper-20261208.0.20261216084304-211a7bd980d4

replace github.com/tg123/sshpiper => ../..

require (
	github.com/pires/go-proxyproto v0.12.0
	github.com/ramr/go-reaper v0.3.1
	github.com/tg123/remotesigner v0.0.3
	github.com/tg123/sshpiper v0.0.0
	github.com/urfave/cli/v2 v2.27.7
	golang.org/x/crypto v0.60.0
	golang.org/x/sys v0.50.0
	golang.org/x/term v0.48.0
	google.golang.org/grpc v1.85.0
)

require (
	github.com/cpuguy83/go-md2man/v2 v2.0.7 // indirect
	github.com/russross/blackfriday/v2 v2.1.0 // indirect
	github.com/xrash/smetrics v0.0.0-20240521201337-686a1a2994c1 // indirect
	golang.org/x/net v0.63.0 // indirect
	golang.org/x/text v0.44.0 // indirect
	google.golang.org/genproto/googleapis/rpc v0.0.0-20260817212433-ac3dfec99bb1 // indirect
	google.golang.org/protobuf v1.37.0-rc.1 // indirect
)
