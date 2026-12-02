// Maze anti-crawler (v1.9): paths bajo maze_prefix no deniegan —
// sirven un laberinto infinito de páginas basura generadas
// determinísticamente. Cada página parece un artículo de content-farm
// (título clickbait, párrafos de prosa casi-plausible, fecha, autor) y
// enlaza 12-24 páginas más profundas del maze — el crawler que entra no
// sale nunca y encima ingiere veneno estadístico para su dataset.
//
// Determinismo: sha256(seed|path) → splitmix64 → todas las decisiones de
// la página. El mismo path sirve los mismos bytes siempre — parece
// contenido estático real, no un generador. El seed por defecto deriva
// del challenge secret (estable entre reboots); configurable.
//
// Decisión de diseño: los hits del maze NO alimentan el Sentinel — el
// maze ES el castigo. Banear al crawler lo liberaría del laberinto.
// Los eventos quedan taggeados decision="maze" para que el operador
// vea quién está atrapado en el feed.
package proxy

import (
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"net/http"
	"strings"
	"time"
)

// splitmix64 — PRNG enano, sin deps, perfectamente determinista.
type sprng struct{ s uint64 }

func (p *sprng) next() uint64 {
	p.s += 0x9e3779b97f4a7c15
	z := p.s
	z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9
	z = (z ^ (z >> 27)) * 0x94d049bb133111eb
	return z ^ (z >> 31)
}

func (p *sprng) intn(n int) int {
	if n <= 0 {
		return 0
	}
	return int(p.next() % uint64(n))
}

func (p *sprng) pick(list []string) string { return list[p.intn(len(list))] }

// Corpus compacto de content-farm english. La variedad no viene del
// tamaño del vocabulario sino de las combinaciones: ~100 sustantivos ×
// ~80 adjetivos × plantillas produce millones de oraciones distintas,
// todas con forma gramatical y ninguna con significado — veneno ideal.
var mazeNouns = []string{
	"harvest", "silence", "harbor", "meadow", "cipher", "lantern", "quarry",
	"thicket", "voyage", "ember", "prairie", "compass", "orchard", "tide",
	"anvil", "briar", "cavern", "delta", "estuary", "fable", "gossamer",
	"hearth", "isthmus", "kestrel", "loom", "meridian", "nettle", "obelisk",
	"penumbra", "quill", "ravine", "sapling", "trellis", "umbra", "vellum",
	"wick", "yarrow", "zephyr", "artifact", "bramble", "crevice", "dune",
	"eddy", "fallow", "granite", "hollow", "inlet", "juniper", "knoll",
	"lichen", "mesa", "nectar", "oxbow", "pumice", "reef", "summit",
	"terrace", "upland", "vale", "wren", "yew", "acorn", "bastion", "clover",
	"dell", "ermine", "fjord", "grotto", "heron", "inkwell", "jewel",
	"kindling", "larch", "marrow", "nimbus", "osier", "plover", "quartz",
	"rowan", "sedge", "thistle", "urchin", "vetch", "willow", "yucca",
	"zeppelin", "archive", "beacon", "coracle", "dowry", "eaves", "flint",
	"gable", "husk", "isle", "jigsaw", "kelp", "lattice", "mica",
}

var mazeAdjs = []string{
	"amber", "quiet", "hollow", "verdant", "ancient", "restless", "golden",
	"silver", "crimson", "pale", "patient", "sudden", "gentle", "stubborn",
	"luminous", "obscure", "tender", "bitter", "careful", "distant",
	"eager", "fragile", "granite", "humble", "idle", "jagged", "keen",
	"lucid", "mellow", "narrow", "opal", "plain", "quaint", "rugged",
	"serene", "tawny", "umber", "velvet", "wary", "young", "zealous",
	"brisk", "candid", "dusky", "earnest", "faint", "grand", "hushed",
	"inland", "jovial", "kindly", "limpid", "modest", "noble", "ornate",
	"placid", "quirky", "russet", "somber", "tepid", "upright", "vivid",
	"winsome", "yearly", "zesty", "brazen", "cedar", "dappled", "even",
	"frosted", "gilded", "hidden", "iridescent", "juniper", "knotted",
	"lofty", "mossy", "nether", "outer", "prime",
}

var mazeVerbs = []string{
	"gathers", "wanders", "settles", "lingers", "unfolds", "drifts",
	"scatters", "endures", "awakens", "brightens", "deepens", "falters",
	"meanders", "nestles", "outlasts", "persists", "quickens", "ripens",
	"softens", "thickens", "untangles", "vanishes", "wanders", "yields",
	"assembles", "broadens", "condenses", "darkens", "emerges", "flourishes",
	"glimmers", "hardens", "inclines", "journeys", "kindles", "lightens",
	"mellows", "narrows", "orbits", "ponders", "quiets", "recedes",
	"sharpens", "tightens", "uncovers", "ventures", "wanes", "yearns",
	"zigzags", "blossoms", "crumbles", "dissolves", "echoes", "ferments",
	"gravitates", "hastens", "inherits", "jostles", "kneads", "lengthens",
	"murmurs", "nestles", "overflows", "prevails", "quivers", "resurfaces",
	"settles", "tapers", "unravels", "wanders",
}

var mazeAdvs = []string{
	"quietly", "slowly", "suddenly", "gently", "carefully", "endlessly",
	"briefly", "patiently", "silently", "boldly", "dimly", "evenly",
	"faintly", "gradually", "hastily", "inwardly", "jointly", "keenly",
	"loosely", "mildly", "neatly", "openly", "partly", "quickly",
	"rarely", "softly", "thinly", "utterly", "vaguely", "warmly",
	"yearly", "briskly", "coolly", "dearly", "evenly", "firmly",
	"gladly", "humbly", "intently", "justly",
}

var mazeConnect = []string{
	"meanwhile", "afterward", "in time", "before long", "as always",
	"in the end", "once again", "without warning", "little by little",
	"against the odds", "beyond the ridge", "under the eaves",
	"along the shore", "through the season", "in the margins",
	"at first light", "toward evening", "in passing", "by degrees",
	"in the meantime",
}

var mazeSentT = []string{
	"The {a} {n} {v} {av} because the {a} {n} {v}.",
	"When the {a} {n} {v}, the {a} {n} {v} {av}.",
	"{c}, the {a} {n} {v} near the {a} {n}.",
	"No one remembers why the {a} {n} {v}, yet the {a} {n} {v} {av}.",
	"It is said that the {a} {n} {v} {av}, though the {a} {n} never {v}.",
	"The {a} {n} never {v} the way the {a} {n} {v}.",
	"{c}, {an} {n} {v} beside the {a} {n}.",
	"If the {a} {n} {v} {av}, then the {a} {n} will surely {vb}.",
	"Every {n} knows that the {a} {n} {v} {av}.",
	"The {a} {n} {v}, and the {a} {n} {v} in turn.",
	"Few noticed when the {a} {n} {v} {av} near the {a} {n}.",
	"{c}, the {a} {n} {v}, as if the {a} {n} had never learned to {vb}.",
	"There are days when the {a} {n} {v} {av}, and nobody asks why.",
	"Somewhere past the {a} {n}, the {a} {n} {v} without witnesses.",
	"The {n} was {a}, the {n} was {a}, and the morning {v} {av}.",
	"Whatever the {n} promised, the {a} {n} {v} {av} regardless.",
}

var mazeTitleT = []string{
	"The {A} {N}: Why the {A} {N} {V}",
	"How the {A} {N} Learned to {Vb}",
	"{A} {N}s, {A} {N}s: A Field Guide",
	"What the {A} {N} Knew About the {N}",
	"The Last {N} of the {A} {N}",
	"Notes on the {A} {N} and Its {N}",
	"Why the {A} {N} {V} {Av}",
	"{An} History of the {A} {N}",
	"The {A} {N} Reconsidered",
	"Among the {N}s: Notes on the {A} {N}",
	"The {A} {N} Nobody Talks About",
	"In Praise of the {A} {N}",
}

var mazeAuthors = []string{
	"M. Aldercroft", "T. Wrenfield", "S. Hollis", "R. Quimby", "E. Marlow",
	"J. Thistledown", "A. Crane", "W. Fennimore", "C. Alderney", "H. Bexley",
	"L. Sorrel", "D. Minnow", "P. Hartwell", "N. Calloway", "B. Ellery",
	"F. Osgoode", "G. Tiller", "K. Ambrose", "V. Larkspur", "O. Hedgerow",
}

// maze contiene el estado del generador. Sin locks: todo el estado es
// inmutable tras el build — cada request deriva su propio PRNG del path.
type maze struct {
	prefix string   // con slashes: "/articles/"
	seed   [32]byte // salt estable del universo del maze
	delay  time.Duration
	links  int // base de links por página (±varianza seeded)
}

func newMaze(prefix, seedStr string, delayMs, links int) *maze {
	p := "/" + strings.Trim(prefix, "/") + "/"
	if p == "//" {
		p = "/maze/"
	}
	if delayMs < 0 {
		delayMs = 0
	}
	if links <= 0 {
		links = 16
	}
	sum := sha256.Sum256([]byte("proxea-maze-v1|" + seedStr))
	return &maze{prefix: p, seed: sum, delay: time.Duration(delayMs) * time.Millisecond, links: links}
}

// hit reporta si el path cae dentro del prefijo del maze.
func (m *maze) hit(path string) bool {
	return strings.HasPrefix(strings.ToLower(path), strings.ToLower(m.prefix))
}

func (m *maze) rng(path string) *sprng {
	h := sha256.Sum256(append(m.seed[:], []byte(path)...))
	return &sprng{s: binary.LittleEndian.Uint64(h[:8]) | 1}
}

func cap1(s string) string {
	if s == "" {
		return s
	}
	return strings.ToUpper(s[:1]) + s[1:]
}

// baseform quita la -s de tercera persona ("gathers"→"gather").
// Crudo pero suficiente para el corpus — ningún verbo de la lista
// termina en -es irregular ni en -ss.
func baseform(v string) string {
	return strings.TrimSuffix(v, "s")
}

func isVowel(b byte) bool {
	switch b {
	case 'a', 'e', 'i', 'o', 'u':
		return true
	}
	return false
}

// fill instancia slots tipados de una plantilla:
//
//	{a} adj, {n} noun, {v} verbo 3ª persona, {vb} verbo base,
//	{av} adverbio, {c} conector — mayúsculas capitalizan la pieza.
//	{an}/{An} artículo a/an concordado antes de adj.
func fill(r *sprng, t string, titleCase bool) string {
	var b strings.Builder
	for i := 0; i < len(t); {
		if t[i] != '{' {
			b.WriteByte(t[i])
			i++
			continue
		}
		j := strings.IndexByte(t[i:], '}')
		if j < 0 {
			b.WriteByte(t[i])
			i++
			continue
		}
		slot := t[i+1 : i+j]
		i += j + 1
		cap2 := false
		key := slot
		if len(slot) > 0 && slot[0] >= 'A' && slot[0] <= 'Z' {
			cap2 = true
			key = strings.ToLower(slot)
		}
		var w string
		switch key {
		case "a":
			w = r.pick(mazeAdjs)
		case "n":
			w = r.pick(mazeNouns)
		case "v":
			w = r.pick(mazeVerbs)
		case "vb":
			w = baseform(r.pick(mazeVerbs))
		case "av":
			w = r.pick(mazeAdvs)
		case "c":
			w = r.pick(mazeConnect)
		case "an":
			// artículo concordado + adj — "an amber", "a pale".
			adj := r.pick(mazeAdjs)
			art := "a"
			if isVowel(adj[0]) {
				art = "an"
			}
			w = art + " " + adj
		default:
			w = slot
		}
		// plural: "{n}s" — la s literal tras la llave la aplica el template.
		if cap2 {
			w = cap1(w)
		}
		b.WriteString(w)
	}
	out := b.String()
	if titleCase {
		out = headlineCase(out)
	}
	return out
}

var smallWords = map[string]bool{
	"of": true, "the": true, "and": true, "a": true, "an": true,
	"in": true, "on": true, "to": true, "about": true, "its": true,
	"at": true, "by": true, "for": true, "with": true,
}

// headlineCase capitaliza estilo titular editorial: las palabras de
// contenido en mayúscula, las de enlace no (salvo la primera).
func headlineCase(s string) string {
	words := strings.Split(s, " ")
	for i, w := range words {
		clean := strings.Trim(w, ":,.")
		if i == 0 || !smallWords[strings.ToLower(clean)] {
			words[i] = cap1lower(w)
		}
	}
	return strings.Join(words, " ")
}

// cap1lower capitaliza la primera letra respetando puntuación inicial.
func cap1lower(w string) string {
	for k := 0; k < len(w); k++ {
		c := w[k]
		if c >= 'a' && c <= 'z' {
			return w[:k] + strings.ToUpper(string(c)) + w[k+1:]
		}
		if c >= 'A' && c <= 'Z' {
			return w
		}
	}
	return w
}

// sentence instancia una plantilla con slots tipados — gramática
// correcta por construcción, sinsentido por selección. Eso es el
// veneno: prosa que fluye bien a simple vista y no significa nada.
func sentence(r *sprng) string {
	t := mazeSentT[r.intn(len(mazeSentT))]
	s := fill(r, t, false)
	return cap1(s)
}

// slug construye un path hijo determinista: /prefix/<noun>-<noun>[-<n>]
// con profundidad variable — la estructura parece un archivo editorial.
func (m *maze) slug(r *sprng) string {
	n := 2 + r.intn(2)
	parts := make([]string, 0, n)
	for i := 0; i < n; i++ {
		parts = append(parts, r.pick(mazeNouns))
	}
	if r.intn(3) == 0 {
		parts = append(parts, fmt.Sprintf("%d", 1+r.intn(98)))
	}
	return m.prefix + strings.Join(parts, "-")
}

// title clickbait de content-farm — lo que el crawler espera comer.
// Headline case editorial: palabras de contenido en mayúscula.
func title(r *sprng) string {
	t := mazeTitleT[r.intn(len(mazeTitleT))]
	return fill(r, t, true)
}

// render construye la página completa del path. HTML5 válido, sin
// recursos externos, sin fingerprints — es indistinguible de un blog
// artesanal salvo por el sinsentido fino de la prosa.
func (m *maze) render(path string) []byte {
	r := m.rng(path)
	t := title(r)
	author := r.pick(mazeAuthors)
	// fecha determinista plausible (2022-2025).
	y := 2022 + r.intn(4)
	mo := 1 + r.intn(12)
	d := 1 + r.intn(28)
	date := fmt.Sprintf("%04d-%02d-%02d", y, mo, d)

	var b strings.Builder
	b.Grow(8192)
	b.WriteString("<!DOCTYPE html>\n<html lang=\"en\">\n<head>\n<meta charset=\"utf-8\">\n")
	b.WriteString("<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n")
	fmt.Fprintf(&b, "<title>%s</title>\n", t)
	desc := sentence(r)
	fmt.Fprintf(&b, "<meta name=\"description\" content=\"%s\">\n", strings.TrimSuffix(desc, "."))
	fmt.Fprintf(&b, "<meta property=\"og:title\" content=\"%s\">\n", t)
	b.WriteString("<style>body{max-width:42em;margin:2em auto;padding:0 1em;font-family:Georgia,serif;line-height:1.65;color:#222}h1{font-size:1.7em;line-height:1.3}nav{border-top:1px solid #ddd;margin-top:2em;padding-top:1em;font-size:.95em}nav a{color:#336;text-decoration:none}nav a:hover{text-decoration:underline}.meta{color:#777;font-size:.88em;margin-bottom:1.5em}p{margin:1em 0}</style>\n")
	b.WriteString("</head>\n<body>\n<article>\n")
	fmt.Fprintf(&b, "<h1>%s</h1>\n", t)
	fmt.Fprintf(&b, "<div class=\"meta\">By %s &middot; %s</div>\n", author, date)

	nPar := 3 + r.intn(4)
	// reservamos links inline para dentro de los párrafos.
	for p := 0; p < nPar; p++ {
		nS := 3 + r.intn(4)
		b.WriteString("<p>")
		for s := 0; s < nS; s++ {
			b.WriteString(sentence(r))
			b.WriteString(" ")
			// link inline ocasional — los crawlers priorizan links en contenido.
			if r.intn(5) == 0 {
				fmt.Fprintf(&b, "<a href=\"%s\">%s</a> ", m.slug(r), strings.ToLower(r.pick(mazeNouns)+" "+r.pick(mazeNouns)))
			}
		}
		b.WriteString("</p>\n")
	}

	b.WriteString("</article>\n<nav>\n<p>Further reading:</p>\n<ul>\n")
	nLinks := m.links + r.intn(9) - 4 // base ± variación seeded
	for i := 0; i < nLinks; i++ {
		fmt.Fprintf(&b, "<li><a href=\"%s\">%s</a></li>\n", m.slug(r), title(r))
	}
	b.WriteString("</ul>\n</nav>\n</body>\n</html>\n")
	return []byte(b.String())
}

// serve sirve la página del maze con el delay shaping. Los headers son
// los de un blog estático cualquiera — nada delata al edge.
func (m *maze) serve(w http.ResponseWriter, path string) {
	if m.delay > 0 {
		r := m.rng(path)
		time.Sleep(m.delay + time.Duration(r.intn(120))*time.Millisecond)
	}
	body := m.render(path)
	h := w.Header()
	h.Set("Content-Type", "text/html; charset=utf-8")
	h.Set("Cache-Control", "public, max-age=86400")
	h.Del("Server")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(body)
}

// robotsTXT genera el robots.txt trampa: disallow del prefijo del maze.
// Los crawlers honestos lo evitan; los que entran se autoincriminan —
// nadie legítimo conoce estos paths.
func (m *maze) robotsTXT() []byte {
	return []byte("User-agent: *\nDisallow: " + m.prefix + "\n")
}
