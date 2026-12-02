// proxea-cli: admin CLI del control plane y del edge local.
//
//	proxea-cli tenants create --id t1 --name "Cliente"
//	proxea-cli rules add --tenant t1 --kind ua --pattern sqlmap --action deny
//	proxea-cli rules list --tenant t1
//	proxea-cli bans list [--tenant t1]
//	proxea-cli events [--tenant t1] [--limit 50]
//	proxea-cli edge status [--admin http://127.0.0.1:8092]
//	proxea-cli edge reload
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"time"
)

var (
	controlURL = flag.String("control", envOr("PROXEA_CONTROL", "http://127.0.0.1:8090"), "URL del control plane")
	adminTok   = flag.String("token", envOr("PROXEA_ADMIN_TOKEN", ""), "admin token")
	edgeAdmin  = flag.String("edge", envOr("PROXEA_EDGE_ADMIN", "http://127.0.0.1:8092"), "admin API del edge")
)

func envOr(k, def string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return def
}

func main() {
	flag.Parse()
	args := flag.Args()
	if len(args) < 2 {
		usage()
		os.Exit(1)
	}
	group, action := args[0], args[1]
	rest := args[2:]

	var err error
	switch group {
	case "tenants":
		err = cmdTenants(action, rest)
	case "rules":
		err = cmdRules(action, rest)
	case "bans":
		err = cmdBans(action, rest)
	case "events":
		err = cmdEvents(action, rest)
	case "edge":
		err = cmdEdge(action, rest)
	default:
		usage()
		os.Exit(1)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}

func usage() {
	fmt.Fprint(os.Stderr, `proxea-cli — admin de PROXEA

  proxea-cli tenants create --id T --name N
  proxea-cli rules add --tenant T --kind ua --pattern PAT --action deny
  proxea-cli rules list --tenant T
  proxea-cli rules toggle --id N --enabled false
  proxea-cli bans list [--tenant T]
  proxea-cli events [--tenant T] [--limit N]
  proxea-cli edge status | reload
`)
}

func do(method, path string, q url.Values) ([]byte, error) {
	u := *controlURL + path
	if len(q) > 0 {
		u += "?" + q.Encode()
	}
	req, err := http.NewRequest(method, u, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+*adminTok)
	c := &http.Client{Timeout: 15 * time.Second}
	resp, err := c.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode >= 400 {
		return nil, fmt.Errorf("%s: %s", resp.Status, body)
	}
	return body, nil
}

func pretty(body []byte) {
	var v any
	if json.Unmarshal(body, &v) == nil {
		out, _ := json.MarshalIndent(v, "", "  ")
		fmt.Println(string(out))
		return
	}
	fmt.Println(string(body))
}

func cmdTenants(action string, args []string) error {
	fs := flag.NewFlagSet("tenants", flag.ExitOnError)
	tid := fs.String("id", "", "tenant id")
	name := fs.String("name", "", "nombre")
	fs.Parse(args)
	switch action {
	case "create":
		if *tid == "" || *name == "" {
			return fmt.Errorf("--id y --name requeridos")
		}
		body, err := do("POST", "/v1/tenants", url.Values{"id": {*tid}, "name": {*name}})
		if err != nil {
			return err
		}
		pretty(body)
	default:
		return fmt.Errorf("acción tenants desconocida: %s", action)
	}
	return nil
}

func cmdRules(action string, args []string) error {
	fs := flag.NewFlagSet("rules", flag.ExitOnError)
	tenant := fs.String("tenant", "", "")
	kind := fs.String("kind", "", "")
	pattern := fs.String("pattern", "", "")
	act := fs.String("action", "deny", "")
	id := fs.Int("id", 0, "")
	enabled := fs.String("enabled", "true", "")
	fs.Parse(args)
	switch action {
	case "add":
		body, err := do("POST", "/v1/rules", url.Values{
			"tenant": {*tenant}, "kind": {*kind}, "pattern": {*pattern}, "action": {*act}})
		if err != nil {
			return err
		}
		pretty(body)
	case "list":
		body, err := do("GET", "/v1/rules", url.Values{"tenant": {*tenant}})
		if err != nil {
			return err
		}
		pretty(body)
	case "toggle":
		body, err := do("POST", fmt.Sprintf("/v1/rules/%d/toggle", *id),
			url.Values{"enabled": {*enabled}})
		if err != nil {
			return err
		}
		pretty(body)
	default:
		return fmt.Errorf("acción rules desconocida: %s", action)
	}
	return nil
}

func cmdBans(action string, args []string) error {
	fs := flag.NewFlagSet("bans", flag.ExitOnError)
	tenant := fs.String("tenant", "", "")
	fs.Parse(args)
	q := url.Values{}
	if *tenant != "" {
		q.Set("tenant", *tenant)
	}
	body, err := do("GET", "/v1/bans", q)
	if err != nil {
		return err
	}
	pretty(body)
	return nil
}

func cmdEvents(action string, args []string) error {
	fs := flag.NewFlagSet("events", flag.ExitOnError)
	tenant := fs.String("tenant", "", "")
	limit := fs.Int("limit", 50, "")
	fs.Parse(args)
	q := url.Values{"limit": {fmt.Sprint(*limit)}}
	if *tenant != "" {
		q.Set("tenant", *tenant)
	}
	body, err := do("GET", "/v1/events", q)
	if err != nil {
		return err
	}
	pretty(body)
	return nil
}

func cmdEdge(action string, args []string) error {
	var u string
	switch action {
	case "status":
		u = *edgeAdmin + "/_proxea/status"
	case "reload":
		u = *edgeAdmin + "/_proxea/reload"
	default:
		return fmt.Errorf("acción edge desconocida: %s", action)
	}
	method := "GET"
	if action == "reload" {
		method = "POST"
	}
	req, _ := http.NewRequest(method, u, nil)
	c := &http.Client{Timeout: 10 * time.Second}
	resp, err := c.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	pretty(body)
	return nil
}
