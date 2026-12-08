package main

import (
	"log"
	"os"

	"github.com/shxxyz/agent-switchboard/internal/bot"
)

func main() {
	if err := bot.Run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr); err != nil {
		log.Fatal(err)
	}
}
