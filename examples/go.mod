module github.com/xiangma9712/facet/examples

go 1.27.5

require (
	connectrpc.com/connect v1.21.1
	github.com/xiangma9712/facet v0.0.0
	github.com/xiangma9712/facet/pkg/auth/pqc v0.0.0
	golang.org/x/sync v0.25.0
)

require (
	github.com/cloudflare/circl v1.6.5 // indirect
	golang.org/x/net v0.65.0 // indirect
	golang.org/x/sys v0.51.0 // indirect
	golang.org/x/text v0.45.0 // indirect
	google.golang.org/protobuf v1.36.12 // indirect
)

replace (
	github.com/xiangma9712/facet => ../
	github.com/xiangma9712/facet/pkg/auth/pqc => ../pkg/auth/pqc
)
