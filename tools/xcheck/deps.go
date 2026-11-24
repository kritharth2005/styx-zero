// Package xcheck holds the wireguard-go cross-check of the feature 1 golden
// vectors (see README.md and docs/decisions/0007-k1-noise-star-fitness.md).
//
// This file only anchors the wireguard-go packages the overlaid test needs,
// so that go.mod and go.sum pin them.
package xcheck

import (
	_ "golang.zx2c4.com/wireguard/conn"
	_ "golang.zx2c4.com/wireguard/device"
	_ "golang.zx2c4.com/wireguard/tai64n"
	_ "golang.zx2c4.com/wireguard/tun/tuntest"
)
