// hy2shim: Hysteria2 上行经中转、下行直连的 UDP shim（端口跳跃 + 双向可选自适应 FEC）
// 用法: hy2shim -c /etc/hy2shim/config.json   (mode: client | server)
package main

import (
	"flag"
	"fmt"
	"log"

	"hy2shim/internal/client"
	"hy2shim/internal/config"
	"hy2shim/internal/server"
)

var version = "dev" // 构建时: -ldflags "-X main.version=1.1.0"

func main() {
	path := flag.String("c", "/etc/hy2shim/config.json", "config file")
	showVer := flag.Bool("v", false, "print version")
	flag.Parse()
	if *showVer {
		fmt.Println(version)
		return
	}
	cfg, err := config.Load(*path)
	if err != nil {
		log.Fatal(err)
	}
	log.Printf("hy2shim %s", version)
	switch cfg.Mode {
	case "client":
		err = client.Run(cfg)
	case "server":
		err = server.Run(cfg)
	}
	if err != nil {
		log.Fatal(err)
	}
}
