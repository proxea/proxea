package nginxshim

import (
	"context"
	"net"
)

type ctxKey struct{}

// ConnContext es el hook para http.Server.ConnContext: guarda la conn
// en el contexto para que el handler pueda marcar la respuesta. Uso:
//
//	srv.ConnContext = nginxshim.ConnContext
func ConnContext(ctx context.Context, c net.Conn) context.Context {
	return context.WithValue(ctx, ctxKey{}, c)
}

// RewriterFrom extrae el Rewriter de la conn si el request atraviesa
// el shim. En tests o setups sin shim devuelve false — el caller sigue
// con el comportamiento normal (los headers de Go, sin sustitución).
func RewriterFrom(ctx context.Context) (Rewriter, bool) {
	c, ok := ctx.Value(ctxKey{}).(net.Conn)
	if !ok {
		return nil, false
	}
	rw, ok := c.(Rewriter)
	return rw, ok
}
