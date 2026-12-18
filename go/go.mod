module github.com/BP-WG/schnorr448/go

go 1.24

require github.com/cyphernet-labs/decaf448.zig/go v0.2.0

replace github.com/cyphernet-labs/decaf448.zig/go => ../deps/decaf448.zig/go
