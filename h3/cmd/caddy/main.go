// The regular Caddy command, with two independently configurable handlers.
package main

import (
	_ "github.com/LiuTangLei/braidpath/h3"
	caddycmd "github.com/caddyserver/caddy/v2/cmd"
	_ "github.com/caddyserver/caddy/v2/modules/standard"
	_ "github.com/caddyserver/forwardproxy"
)

func main() { caddycmd.Main() }
