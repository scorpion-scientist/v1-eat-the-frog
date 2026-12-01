//go:build !windows

package main

import "log"

func main() { log.Fatal("The desktop service requires Windows") }
