package main

//go:generate go run github.com/cilium/ebpf/cmd/bpf2go -cc clang -target amd64 -cflags "-O2 -g -Wall" bpf ebpf/bpf.c -- -I./ebpf
