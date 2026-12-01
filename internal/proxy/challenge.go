// JS challenge anti-bot: cuando el Sentinel manda tarpit por score
// (no por ban activo), en vez de quemar segundos de tarpit se sirve
// una página con un proof-of-work sha256. El navegador encuentra un
// nonce tal que sha256(chal|nonce) empiece con N ceros hex y lo postea
// a /_px-challenge; el edge verifica (O(1), una sola hash) y emite la
// cookie px_ch = "<exp>.<HMAC(secret, ck|ip|ua|exp)>" válida 6h.
// Todo el verificado es O(1) memoria — nada de I/O en request path.
package proxy

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"
)

const (
	challengePath   = "/_px-challenge"
	challengeCookie = "px_ch"
	cookieTTL       = 6 * time.Hour
	chalTTL         = 10 * time.Minute // vigencia del reto emitido
)

// chalSig firma el reto: HMAC(secret, "pow"|ip|ua|exp). Dominio
// separado ("pow") para que un reto no valga como cookie y viceversa.
func (e *Edge) chalSig(ip, ua string, exp int64) string {
	m := hmac.New(sha256.New, e.chalSecret)
	fmt.Fprintf(m, "pow|%s|%s|%d", ip, ua, exp)
	return hex.EncodeToString(m.Sum(nil))
}

// cookieSig firma la cookie: HMAC(secret, "ck"|ip|ua|exp).
func (e *Edge) cookieSig(ip, ua string, exp int64) string {
	m := hmac.New(sha256.New, e.chalSecret)
	fmt.Fprintf(m, "ck|%s|%s|%d", ip, ua, exp)
	return hex.EncodeToString(m.Sum(nil))
}

// newChallenge emite "<exp>.<sig>" atado a ip+ua con vigencia corta.
func (e *Edge) newChallenge(ip, ua string) string {
	exp := time.Now().Add(chalTTL).Unix()
	return fmt.Sprintf("%d.%s", exp, e.chalSig(ip, ua, exp))
}

// validChallengeCookie: cookie px_ch vigente y firmada para esta
// ip+ua. Comparación en tiempo constante.
func (e *Edge) validChallengeCookie(r *http.Request, ip string) bool {
	c, err := r.Cookie(challengeCookie)
	if err != nil {
		return false
	}
	expStr, sig, ok := strings.Cut(c.Value, ".")
	if !ok {
		return false
	}
	exp, err := strconv.ParseInt(expStr, 10, 64)
	if err != nil || time.Now().Unix() > exp {
		return false
	}
	return hmac.Equal([]byte(sig), []byte(e.cookieSig(ip, r.UserAgent(), exp)))
}

// verifyPoW comprueba chal (firma + vigencia + ip/ua del cliente) y
// que sha256(chal|nonce) tenga diff ceros hex iniciales.
func (e *Edge) verifyPoW(r *http.Request, ip, chal, nonce string) bool {
	expStr, sig, ok := strings.Cut(chal, ".")
	if !ok || nonce == "" || len(nonce) > 20 {
		return false
	}
	exp, err := strconv.ParseInt(expStr, 10, 64)
	if err != nil || time.Now().Unix() > exp {
		return false
	}
	if !hmac.Equal([]byte(sig), []byte(e.chalSig(ip, r.UserAgent(), exp))) {
		return false
	}
	sum := sha256.Sum256([]byte(chal + "|" + nonce))
	h := hex.EncodeToString(sum[:])
	return strings.HasPrefix(h, strings.Repeat("0", e.chalDiff))
}

// serveChallengePage responde 200 con la página PoW. El HTML es
// estático salvo chal (inyectado como JSON string, sin escapado
// manual) y la dificultad.
func (e *Edge) serveChallengePage(w http.ResponseWriter, r *http.Request, ip string) {
	chal, _ := json.Marshal(e.newChallenge(ip, r.UserAgent()))
	page := strings.NewReplacer(
		"__CHAL__", string(chal),
		"__DIFF__", strconv.Itoa(e.chalDiff),
		"__PATH__", challengePath,
	).Replace(challengeHTML)
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	io.WriteString(w, page)
}

// serveChallengeVerify procesa POST/GET /_px-challenge.
// Params: ?chal=&nonce= en query o JSON {"chal": "...", "nonce": "..."}.
func (e *Edge) serveChallengeVerify(w http.ResponseWriter, r *http.Request, ip string) {
	chal := r.URL.Query().Get("chal")
	nonce := r.URL.Query().Get("nonce")
	if chal == "" && r.Method == "POST" {
		var b struct {
			Chal  string `json:"chal"`
			Nonce string `json:"nonce"`
		}
		body, err := io.ReadAll(io.LimitReader(r.Body, 4096))
		if err == nil {
			_ = json.Unmarshal(body, &b)
		}
		chal, nonce = b.Chal, b.Nonce
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	if !e.verifyPoW(r, ip, chal, nonce) {
		w.WriteHeader(http.StatusForbidden)
		io.WriteString(w, `{"ok":false}`+"\n")
		return
	}
	exp := time.Now().Add(cookieTTL).Unix()
	val := fmt.Sprintf("%d.%s", exp, e.cookieSig(ip, r.UserAgent(), exp))
	http.SetCookie(w, &http.Cookie{
		Name:     challengeCookie,
		Value:    val,
		Path:     "/",
		Expires:  time.Unix(exp, 0),
		MaxAge:   int(cookieTTL.Seconds()),
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
	})
	io.WriteString(w, `{"ok":true}`+"\n")
}

// challengeHTML: página mínima — calcula nonce por fuerza bruta y lo
// postea. sha256 en JS puro (funciona sin crypto.subtle / sin HTTPS).
const challengeHTML = `<!doctype html><html><head><meta charset="utf-8">
<title>Verificando</title></head><body>
<p>Verificando tu navegador&hellip;</p>
<script>
function sha256(r){function n(r,n){return r>>>n|r<<32-n}for(var t,e,o=Math.pow,u=o(2,32),f="length",a="",c=[],i=8*r[f],h=sha256.h=sha256.h||[],l=sha256.k=sha256.k||[],g=l[f],s={},d=2;g<64;d++)if(!s[d]){for(t=0;t<313;t+=d)s[t]=d;h[g]=o(d,.5)*u|0,l[g++]=o(d,1/3)*u|0}for(r+="\x80";r[f]%64-56;)r+="\x00";for(t=0;t<r[f];t++){if((e=r.charCodeAt(t))>>8)return;c[t>>2]|=e<<(3-t)%4*8}for(c[c[f]]=i/u|0,c[c[f]]=i,e=0;e<c[f];){var m=c.slice(e,e+=16),p=h;for(h=h.slice(0,8),t=0;t<64;t++){var v=m[t-15],w=m[t-2],A=h[0],C=h[4],D=h[7]+(n(C,6)^n(C,11)^n(C,25))+(C&h[5]^~C&h[6])+l[t]+(m[t]=t<16?m[t]:m[t-16]+(n(v,7)^n(v,18)^v>>>3)+m[t-7]+(n(w,17)^n(w,19)^w>>>10)|0);h=[D+(n(A,2)^n(A,13)^n(A,22))+(A&h[1]^A&h[2]^h[1]&h[2])|0].concat(h),h[4]=h[4]+D|0}for(t=0;t<8;t++)h[t]=h[t]+p[t]|0}for(t=0;t<8;t++)for(e=3;e+1;e--){var y=h[t]>>8*e&255;a+=(16>y?0:"")+y.toString(16)}return a}
var chal=__CHAL__,diff=__DIFF__,pad="0000000000000000".slice(0,diff),nonce=0;
setTimeout(function(){
  while(sha256(chal+"|"+nonce).slice(0,diff)!==pad){nonce++}
  fetch("__PATH__",{method:"POST",headers:{"Content-Type":"application/json"},
    body:JSON.stringify({chal:chal,nonce:String(nonce)})})
    .then(function(r){if(r.ok){location.reload()}else{document.title="Error"}});
},10);
</script></body></html>`
