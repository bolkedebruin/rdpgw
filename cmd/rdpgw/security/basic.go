package security

import (
	"context"
	"errors"
	"fmt"
	"log"
	"strings"
)

var (
	Hosts         []string
	HostSelection string
)

func CheckHost(ctx context.Context, host string) (bool, error) {
	switch HostSelection {
	case "any":
		// The client chooses the host, so check it here as well as when
		// the RDP file is made: without token auth that check never runs,
		// and with it the name may resolve differently by now.
		if err := Destinations.Allow(host); err != nil {
			return false, err
		}
		return true, nil
	case "signed":
		// /connect checks the signed query token and the host in it, and puts
		// the host in the PAA token. CheckPAACookie copies it to TargetServer.
		t := getTunnel(ctx)
		if t == nil || t.TargetServer == "" {
			return false, errors.New("no token-bound target host found in context")
		}
		if t.TargetServer != host {
			return false, fmt.Errorf("host %s does not match token host %s", host, t.TargetServer)
		}
		return true, nil
	case "roundrobin", "unsigned":
		s := getTunnel(ctx)
		if s.User.UserName() == "" {
			return false, errors.New("no valid session info or username found in context")
		}

		log.Printf("Checking host for user %s", s.User.UserName())
		for _, h := range Hosts {
			h = strings.Replace(h, "{{ preferred_username }}", s.User.UserName(), 1)
			if h == host {
				return true, nil
			}
		}
		return false, fmt.Errorf("invalid host %s", host)
	}

	return false, errors.New("unrecognized host selection criteria")
}
