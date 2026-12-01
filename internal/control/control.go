// Package control es el cliente edge→control-plane:
// reporta bans/eventos y jala la config (reglas) del tenant.
// Nunca bloquea el data-plane: los callers lanzan las llamadas
// en goroutines o cola; un control caído solo deja de enriquecer.
package control

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// Client habla con /v1 del control con el edge_token del tenant.
type Client struct {
	base   string
	tenant string
	token  string
	hc     *http.Client
}

func New(baseURL, tenant, token string) *Client {
	return &Client{
		base:   baseURL,
		tenant: tenant,
		token:  token,
		hc:     &http.Client{Timeout: 10 * time.Second},
	}
}

// Config es lo que devuelve GET /v1/edges/{tenant}/config.
// allowlist, warm y vhosts son opcionales: el edge tolera su ausencia.
type Config struct {
	Tenant    string           `json:"tenant"`
	Rules     []map[string]any `json:"rules"`
	Feeds     []map[string]any `json:"feeds"`
	TS        int64            `json:"ts"`
	Allowlist []AllowEntry     `json:"allowlist,omitempty"`
	Warm      []WarmEntry      `json:"warm,omitempty"`
	Vhosts    []Vhost          `json:"vhosts,omitempty"`
	// CanaryPaths: paths trampa que el edge deniega con score máximo
	// (v1.4). nil = campo ausente → conserva la lista vigente; [] → vacía.
	CanaryPaths []string `json:"canary_paths,omitempty"`
	// WAFDirectives: virtual patching — seclang extra que se concatena
	// DESPUÉS de las directivas del yaml y recompila Coraza (v1.4).
	// *string para distinguir ausente (conserva) de "" explícito (quita).
	WAFDirectives *string `json:"waf_directives,omitempty"`
	// CredCanaries: marcadores de credenciales-trampa (v1.6). Un POST
	// a auth_path que contiene el marcador → ban + deny. Misma
	// semántica que canary_paths: nil = conserva, [] = vacía.
	CredCanaries []string `json:"cred_canaries,omitempty"`
}

// Vhost: dominio público → origin remoto. El edge proxy-ea el Host que
// matchea y autentica la llamada al origin con X-Proxea-Origin-Auth.
type Vhost struct {
	Domain       string `json:"domain"`        // "cliente.com"
	OriginURL    string `json:"origin_url"`    // "https://origen.cliente:8443"
	OriginSecret string `json:"origin_secret"` // px_...
}

// AllowEntry: CIDR permitido empujado por el control (+nota auditiva).
type AllowEntry struct {
	CIDR string `json:"cidr"`
	Note string `json:"note,omitempty"`
}

// WarmEntry: reputación semilla (score previo conocido por el control).
type WarmEntry struct {
	IP    string  `json:"ip"`
	Score float64 `json:"score"`
}

// HeartbeatBody: POST /v1/edges/{t}/heartbeat cada 30s.
// Meter lleva los deltas de tráfico por vhost desde el último latido
// (v1.6): el control los persiste para cuotas SaaS por dominio.
type HeartbeatBody struct {
	EdgeID     string       `json:"edge_id"`
	Version    string       `json:"version"`
	UptimeS    int64        `json:"uptime_s"`
	RulesCount int          `json:"rules_count"`
	RPS1m      float64      `json:"rps_1m"`
	Meter      []MeterDelta `json:"meter,omitempty"`
}

// MeterDelta: tráfico de un vhost entre dos heartbeats.
type MeterDelta struct {
	Domain   string `json:"domain"`
	Requests int64  `json:"requests"`
	BytesIn  int64  `json:"bytes_in"`
	BytesOut int64  `json:"bytes_out"`
}

// Heartbeat reporta liveness del edge. No lleva auth extra: usa el
// edge_token del client como el resto de endpoints.
func (c *Client) Heartbeat(b HeartbeatBody) error {
	resp, err := c.do("POST", "/heartbeat", nil, b)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return fmt.Errorf("heartbeat: status %d", resp.StatusCode)
	}
	return nil
}

// enrollSleep es inyectable en tests para no esperar el backoff real.
var enrollSleep = time.Sleep

// Enroll registra el edge contra POST {base}/v1/edges/enroll (sin
// tenant en el path — el enroll_token identifica al tenant).
// Devuelve el edge_token que hay que persistir para próximos boots.
func Enroll(base, tenant, enrollToken, edgeID string) (string, error) {
	u := strings.TrimRight(base, "/") + "/v1/edges/enroll"
	body, _ := json.Marshal(map[string]string{
		"tenant":       tenant,
		"enroll_token": enrollToken,
		"edge_id":      edgeID,
	})
	hc := &http.Client{Timeout: 10 * time.Second}
	var lastErr error
	for i := 0; i < 3; i++ {
		if i > 0 {
			enrollSleep(time.Duration(i) * time.Second) // backoff suave
		}
		req, err := http.NewRequest("POST", u, bytes.NewReader(body))
		if err != nil {
			return "", err
		}
		req.Header.Set("Content-Type", "application/json")
		resp, err := hc.Do(req)
		if err != nil {
			lastErr = err
			continue
		}
		var out struct {
			EdgeToken string `json:"edge_token"`
			Token     string `json:"token"`
		}
		err = json.NewDecoder(resp.Body).Decode(&out)
		resp.Body.Close()
		if resp.StatusCode != 200 {
			lastErr = fmt.Errorf("enroll: status %d", resp.StatusCode)
			continue
		}
		if err != nil {
			lastErr = err
			continue
		}
		tok := out.EdgeToken
		if tok == "" {
			tok = out.Token // tolera ambos nombres en la respuesta
		}
		if tok == "" {
			lastErr = fmt.Errorf("enroll: respuesta sin token")
			continue
		}
		return tok, nil
	}
	return "", lastErr
}

func (c *Client) do(method, path string, q url.Values, body any) (*http.Response, error) {
	u := fmt.Sprintf("%s/v1/edges/%s%s", c.base, url.PathEscape(c.tenant), path)
	if q != nil {
		u += "?" + q.Encode()
	}
	var rd *bytes.Reader
	if body != nil {
		raw, _ := json.Marshal(body)
		rd = bytes.NewReader(raw)
	} else {
		rd = bytes.NewReader(nil)
	}
	req, err := http.NewRequest(method, u, rd)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+c.token)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	return c.hc.Do(req)
}

// PullConfig descarga reglas+feeds del tenant.
func (c *Client) PullConfig() (*Config, error) {
	resp, err := c.do("GET", "/config", nil, nil)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return nil, fmt.Errorf("pull config: status %d", resp.StatusCode)
	}
	var cfg Config
	if err := json.NewDecoder(resp.Body).Decode(&cfg); err != nil {
		return nil, err
	}
	return &cfg, nil
}

// ReportBan envía un ban del Sentinel al control.
func (c *Client) ReportBan(ip, reason string, score float64, until time.Time) error {
	q := url.Values{
		"ip":     {ip},
		"reason": {reason},
		"score":  {fmt.Sprintf("%.1f", score)},
		"until":  {fmt.Sprintf("%d", until.Unix())},
	}
	resp, err := c.do("POST", "/ban", q, nil)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return fmt.Errorf("report ban: status %d", resp.StatusCode)
	}
	return nil
}

// ReportEvent envía un evento de auditoría al control.
// POST /v1/events?tenant=… con el evento en body JSON.
func (c *Client) ReportEvent(ev map[string]any) error {
	u := fmt.Sprintf("%s/v1/events?tenant=%s", c.base,
		url.QueryEscape(c.tenant))
	raw, _ := json.Marshal(ev)
	req, err := http.NewRequest("POST", u, bytes.NewReader(raw))
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+c.token)
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.hc.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return fmt.Errorf("report event: status %d", resp.StatusCode)
	}
	return nil
}
