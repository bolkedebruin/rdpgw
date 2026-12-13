package main

import (
	"context"
	"testing"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

func TestRecoverPanic(t *testing.T) {
	info := &grpc.UnaryServerInfo{FullMethod: "/test/Panic"}
	panics := func(ctx context.Context, req interface{}) (interface{}, error) {
		panic("boom")
	}
	resp, err := recoverPanic(context.Background(), nil, info, panics)
	if resp != nil {
		t.Errorf("got response %v, want nil", resp)
	}
	if status.Code(err) != codes.Internal {
		t.Errorf("got error %v, want code Internal", err)
	}
}

func TestRecoverPanicPassesThrough(t *testing.T) {
	info := &grpc.UnaryServerInfo{FullMethod: "/test/Ok"}
	ok := func(ctx context.Context, req interface{}) (interface{}, error) {
		return "ok", nil
	}
	resp, err := recoverPanic(context.Background(), nil, info, ok)
	if resp != "ok" || err != nil {
		t.Errorf("got %v, %v; want ok, nil", resp, err)
	}
}
