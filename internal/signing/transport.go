package signing

import (
	"context"
	"crypto/tls"
	"errors"
	"net/http"
	"net/http/httptrace"
)

var ErrMissingSecret = errors.New(MissingSecret)

// AtConnection signs each attempt after connection acquisition. The caller must
// cancel the returned context after handling the response.
func AtConnection(req *http.Request, h2c bool, sign func(http.Header) bool) (*http.Request, context.CancelCauseFunc) {
	ctx, cancel := context.WithCancelCause(req.Context())
	return req.WithContext(httptrace.WithClientTrace(ctx, &httptrace.ClientTrace{
		GotConn: func(info httptrace.GotConnInfo) {
			if context.Cause(ctx) != ErrMissingSecret && sign(req.Header) {
				return
			}
			cancel(ErrMissingSecret)
			// HTTP/2 checks cancellation before encoding headers. HTTP/1 can
			// queue a write even after cancellation, so close the socket first.
			conn := info.Conn
			if tlsConn, ok := conn.(*tls.Conn); ok {
				if tlsConn.ConnectionState().NegotiatedProtocol == "h2" {
					return
				}
				conn = tlsConn.NetConn()
			}
			if !h2c {
				_ = conn.Close()
			}
		},
	})), cancel
}
