package netlink

import (
	"errors"
	"io"
	"testing"
)

type testTimeoutError struct{}

func (testTimeoutError) Error() string   { return "i/o timeout" }
func (testTimeoutError) Timeout() bool   { return true }
func (testTimeoutError) Temporary() bool { return true }

func TestShouldCloseTLS(t *testing.T) {
	tests := []struct {
		name string
		err  error
		want bool
	}{
		{name: "nil", err: nil, want: false},
		{name: "EOF", err: io.EOF, want: false},
		{name: "timeout", err: testTimeoutError{}, want: false},
		{name: "fatal", err: errors.New("protocol error"), want: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := shouldCloseTLS(tt.err); got != tt.want {
				t.Errorf("shouldCloseTLS(%v) = %v, want %v", tt.err, got, tt.want)
			}
		})
	}
}
