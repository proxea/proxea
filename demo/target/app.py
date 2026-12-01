"""Acme Shop — the demo target. A small, ordinary-looking application
that attackers love to probe: login form, search endpoint, product pages.

It is intentionally unremarkable. The point of the demo is not that this
app is secure or insecure — it's that you cannot reach it except through
the Proxea edge, and the edge decides what you look like.
"""
from fastapi import FastAPI, Form, Request
from fastapi.responses import HTMLResponse, JSONResponse

app = FastAPI(title="Acme Shop", docs_url=None, redoc_url=None, openapi_url=None)

USERS = {"admin": "correct-horse-battery", "demo": "demo1234"}
PRODUCTS = [
    {"id": 1, "name": "Anvil", "price": 199},
    {"id": 2, "name": "Rocket Skates", "price": 349},
    {"id": 3, "name": "Giant Rubber Band", "price": 49},
]

PAGE = """<!doctype html><html><head><title>Acme Shop</title></head>
<body><h1>Acme Shop</h1>{body}</body></html>"""


def page(body: str) -> HTMLResponse:
    return HTMLResponse(PAGE.format(body=body))


@app.get("/", response_class=HTMLResponse)
def index():
    return page("""
<p>Everything a coyote needs.</p>
<ul>
  <li><a href="/products">Products</a></li>
  <li><a href="/login">Sign in</a></li>
  <li><a href="/search?q=anvil">Search</a></li>
</ul>""")


@app.get("/products", response_class=HTMLResponse)
def products():
    items = "".join(f'<li><a href="/products/{p["id"]}">{p["name"]}</a> — ${p["price"]}</li>' for p in PRODUCTS)
    return page(f"<h2>Catalog</h2><ul>{items}</ul>")


@app.get("/products/{pid}", response_class=HTMLResponse)
def product(pid: int):
    p = next((x for x in PRODUCTS if x["id"] == pid), None)
    if not p:
        return page("<h2>Not found</h2>")
    return page(f"<h2>{p['name']}</h2><p>Price: ${p['price']}</p>")


@app.get("/search", response_class=HTMLResponse)
def search(q: str = ""):
    hits = [p for p in PRODUCTS if q.lower() in p["name"].lower()]
    items = "".join(f"<li>{p['name']}</li>" for p in hits) or "<li>no results</li>"
    return page(f"<h2>Search: {q}</h2><ul>{items}</ul>")


@app.get("/login", response_class=HTMLResponse)
def login_form():
    return page("""
<h2>Sign in</h2>
<form method="post" action="/login">
  <input name="username" placeholder="username"><br>
  <input name="password" type="password" placeholder="password"><br>
  <button type="submit">Sign in</button>
</form>""")


@app.post("/login")
def login(username: str = Form(...), password: str = Form(...)):
    if USERS.get(username) == password:
        return JSONResponse({"status": "ok", "user": username})
    return JSONResponse({"status": "denied"}, status_code=401)


@app.get("/health")
def health():
    return {"status": "ok"}
