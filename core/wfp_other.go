//go:build !windows

package main

import (
	"errors"
	"net"
)

type WFPRules struct {
	Interface uint32
	Programs  []string
	BlockIPv6 bool
}

type WFPSession struct{}

func findInterfaceIndex(name string) (uint32, error) {
	iface, err := net.InterfaceByName(name)
	if err != nil {
		return 0, err
	}
	return uint32(iface.Index), nil
}

func startWFP(r WFPRules) (*WFPSession, error) {
	return nil, errors.New("WFP is only supported on Windows")
}

func (s *WFPSession) Close() error {
	return nil
}
