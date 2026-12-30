"""Labelled corpus for rules_web: (path, expected rules, code).

Every rule has at least one vulnerable and one innocent case; an empty
expected list means the code must produce no findings at all.
tests/test_rules_web.py asserts the labels and the coverage.
"""

CASES_WEB: list[tuple[str, list[str], str]] = [
    # --- JS/TS: DOM XSS ---
    ("app.js", ["js/dom-xss"],
     "const name = req.query.name;\nel.innerHTML = name;\n"),
    ("app.js", ["js/dom-xss"],
     "el.insertAdjacentHTML('beforeend', location.hash);\n"),
    ("app.js", [], "el.textContent = req.query.name;\n"),
    ("app.js", [], "el.innerHTML = DOMPurify.sanitize(req.query.html);\n"),
    ("app.js", [], "el.innerHTML = '<b>static</b>';\n"),
    ("app.js", [], "// el.innerHTML = req.query.name;\nconst s = 'innerHTML = x';\n"),
    # raw-HTML framework bindings
    ("view.tsx", ["js/unsafe-html-binding"],
     "return <div dangerouslySetInnerHTML={{ __html: comment }} />;\n"),
    ("view.tsx", [], "return <div dangerouslySetInnerHTML={{ __html: '<b>hi</b>' }} />;\n"),
    ("view.tsx", [],
     "return <div dangerouslySetInnerHTML={{ __html: DOMPurify.sanitize(comment) }} />;\n"),
    ("view.vue", ["js/unsafe-html-binding"], "<div v-html=\"userBio\"></div>\n"),
    ("view.vue", [], "<div v-html=\"'<b>hi</b>'\"></div>\n"),
    ("app.ts", ["js/unsafe-html-binding"],
     "this.html = this.sanitizer.bypassSecurityTrustHtml(userHtml);\n"),
    # SSTI
    ("app.js", ["js/ssti"], "const out = ejs.render(req.body.template, {});\n"),
    ("app.js", ["js/ssti"], "const tpl = Handlebars.compile(req.query.tpl);\n"),
    ("app.js", [], "const out = ejs.render('<h1><%= name %></h1>', { name });\n"),
    # NoSQL injection
    ("app.js", ["js/nosql-injection"], "const users = await User.find(req.query);\n"),
    ("app.js", ["js/nosql-injection"],
     "await User.find({ $where: 'this.name == ' + req.query.name });\n"),
    ("app.js", [], "await User.find({ email: String(req.body.email) });\n"),
    ("app.js", [], "await User.find({ email: 'a@example.com' });\n"),
    # prototype pollution (Object.assign alone is not flagged)
    ("app.js", ["js/prototype-pollution"], "_.merge(config, req.body);\n"),
    ("app.js", ["js/prototype-pollution"], "_.set(settings, req.body.path, req.body.value);\n"),
    ("app.js", [], "_.merge({}, defaults);\n"),
    ("app.js", [], "Object.assign(target, req.body);\n"),
    # JWT
    ("app.js", ["js/jwt-none"],
     "jwt.verify(token, key, { algorithms: ['none'] });\n"),
    ("app.js", [], "jwt.verify(token, key, { algorithms: ['HS256'] });\n"),
    ("app.js", ["js/jwt-decode-no-verify"],
     "const payload = jwt.decode(token);\nif (payload.role === 'admin') grant();\n"),
    ("app.js", [],
     "const payload = jwt.decode(token);\nif (payload.exp < Date.now() / 1000) refresh();\n"),
    ("app.js", [],
     "const payload = jwt.verify(token, key);\nif (payload.role === 'admin') grant();\n"),
    # TLS / weak random
    ("app.js", ["js/tls-off"], "new https.Agent({ rejectUnauthorized: false });\n"),
    ("app.js", [], "new https.Agent({ rejectUnauthorized: true });\n"),
    ("app.js", ["js/weak-random"], "const sessionToken = Math.random().toString(36);\n"),
    ("app.js", [], "const jitter = Math.random() * 100;\n"),
    # SSRF / open redirect
    ("app.js", ["js/ssrf"], "const url = req.query.url;\nawait fetch(url);\n"),
    ("app.js", ["js/ssrf"], "await axios.get(req.body.callbackUrl);\n"),
    ("app.js", [], "await fetch('https://api.example.com/health');\n"),
    ("app.js", [], "async function load(url) { return fetch(url); }\n"),
    ("app.js", ["js/open-redirect"], "res.redirect(req.query.next);\n"),
    ("app.js", [], "res.redirect('/dashboard');\n"),
    # postMessage
    ("app.js", ["js/postmessage-origin"],
     "window.addEventListener('message', (e) => { document.title = e.data; });\n"),
    ("app.js", [],
     "window.addEventListener('message', (e) => {\n"
     "  if (e.origin !== 'https://example.com') return;\n"
     "  document.title = e.data;\n});\n"),
    # cookies / CORS
    ("app.js", ["js/insecure-cookie"],
     "res.cookie('session', id, { httpOnly: false, secure: true });\n"),
    ("app.js", ["js/insecure-cookie"],
     "res.cookie('session', id, { httpOnly: true, sameSite: 'none' });\n"),
    ("app.js", [],
     "res.cookie('session', id, { httpOnly: true, secure: true, sameSite: 'lax' });\n"),
    ("app.js", ["js/cors-credentials"], "app.use(cors({ origin: '*', credentials: true }));\n"),
    ("app.js", [], "app.use(cors({ origin: '*' }));\n"),
    ("app.js", [],
     "app.use(cors({ origin: 'https://example.com', credentials: true }));\n"),

    # --- Go ---
    ("main.go", ["go/tls-off"],
     "package main\nimport \"crypto/tls\"\n"
     "var cfg = &tls.Config{InsecureSkipVerify: true}\n"),
    ("main.go", [], "var cfg = &tls.Config{InsecureSkipVerify: false}\n"),
    ("main.go", ["go/template-html"], "data := template.HTML(userInput)\n"),
    ("main.go", [], "data := template.HTML(\"<b>hi</b>\")\n"),
    ("main.go", [], "data := template.HTML(html.EscapeString(userInput))\n"),
    ("main.go", ["go/text-template-http"],
     "import \"text/template\"\nfunc h(w http.ResponseWriter, r *http.Request) {\n"
     "\ttmpl.Execute(w, data)\n}\n"),
    ("main.go", [],
     "import \"html/template\"\nfunc h(w http.ResponseWriter, r *http.Request) {\n"
     "\ttmpl.Execute(w, data)\n}\n"),
    ("main.go", ["go/ssrf"],
     "target := r.FormValue(\"url\")\nresp, err := http.Get(target)\n"),
    ("main.go", [], "resp, err := http.Get(\"https://api.example.com/health\")\n"),
    ("main.go", ["go/zip-slip"],
     "for _, f := range archive.File {\n"
     "\tpath := filepath.Join(dest, f.Name)\n"
     "\tout, err := os.Create(path)\n}\n"),
    ("main.go", [],
     "for _, f := range archive.File {\n"
     "\tif !filepath.IsLocal(f.Name) { continue }\n"
     "\tpath := filepath.Join(dest, f.Name)\n"
     "\tout, err := os.Create(path)\n}\n"),
    ("main.go", ["go/jwt-unverified"], "token, _, err := parser.ParseUnverified(raw, &claims)\n"),
    ("main.go", [], "token, err := jwt.ParseWithClaims(raw, &claims, keyFunc)\n"),
    ("main.go", ["go/weak-crypto"], "import \"crypto/des\"\n"),
    ("main.go", [], "import \"crypto/aes\"\n"),
    ("main.go", ["go/weak-random"],
     "import \"math/rand\"\ntoken := rand.Intn(1000000)\n"),
    ("main.go", [], "import \"math/rand\"\njitter := rand.Intn(100)\n"),
    ("main.go", [],
     "import \"crypto/rand\"\nsessionToken := make([]byte, 16)\nrand.Read(sessionToken)\n"),

    # --- PHP ---
    ("index.php", ["php/xss"], "<?php echo $_GET['q'];\n"),
    ("index.php", ["php/xss"], "<?php $q = $_POST['q'];\nprint $q;\n"),
    ("index.php", [], "<?php echo htmlspecialchars($_GET['q'], ENT_QUOTES);\n"),
    ("index.php", [], "<?php echo '<b>static</b>';\n"),
    ("index.php", ["php/unserialize"], "<?php $data = unserialize($_COOKIE['data']);\n"),
    ("index.php", [],
     "<?php $data = unserialize($blob, ['allowed_classes' => false]);\n"),
    ("index.php", ["php/ssti"], "<?php echo $twig->createTemplate($_GET['tpl'])->render([]);\n"),
    ("index.php", [], "<?php echo $twig->render('page.html.twig', ['name' => $_GET['name']]);\n"),
    ("index.php", ["php/extract-input"], "<?php extract($_POST);\n"),
    ("index.php", [], "<?php extract($defaults);\n"),
    ("index.php", ["php/weak-password-hash"], "<?php $hash = md5($_POST['password']);\n"),
    ("index.php", [], "<?php $etag = md5($fileContents);\n"),
    ("index.php", [], "<?php $hash = password_hash($_POST['password'], PASSWORD_DEFAULT);\n"),
    ("index.php", ["php/loose-compare"],
     "<?php if ($storedHash == $_GET['token']) { grant(); }\n"),
    ("index.php", [], "<?php if (hash_equals($storedHash, $_GET['token'])) { grant(); }\n"),
    ("index.php", [], "<?php if ($count == 0) { empty(); }\n"),
    ("index.php", ["php/tls-off"],
     "<?php curl_setopt($ch, CURLOPT_SSL_VERIFYPEER, false);\n"),
    ("index.php", [], "<?php curl_setopt($ch, CURLOPT_SSL_VERIFYPEER, true);\n"),
    ("index.php", ["php/xxe"], "<?php $doc->loadXML($xml, LIBXML_NOENT | LIBXML_NONET);\n"),
    ("index.php", [], "<?php $doc->loadXML($xml, LIBXML_NONET);\n"),

    # --- Ruby ---
    ("show.html.erb", ["rb/xss"], "<%= raw(params[:bio]) %>\n"),
    ("show.html.erb", ["rb/xss"], "<%= params[:bio].html_safe %>\n"),
    ("show.html.erb", [], "<%= sanitize(params[:bio]) %>\n"),
    ("show.html.erb", [], "<%= '<b>hi</b>'.html_safe %>\n"),
    ("app.rb", ["rb/unsafe-deserialize"], "data = Marshal.load(params[:data])\n"),
    ("app.rb", ["rb/unsafe-deserialize"], "data = YAML.unsafe_load(params[:yaml])\n"),
    ("app.rb", [], "data = YAML.load(params[:yaml])\n"),
    ("app.rb", [], "data = YAML.safe_load(params[:yaml])\n"),
    ("app.rb", ["rb/mass-assignment"], "user.update(params.require(:user).permit!)\n"),
    ("app.rb", [], "user.update(params.require(:user).permit(:name, :email))\n"),
    ("app.rb", ["rb/tls-off"], "ctx.verify_mode = OpenSSL::SSL::VERIFY_NONE\n"),
    ("app.rb", [], "ctx.verify_mode = OpenSSL::SSL::VERIFY_PEER\n"),
    ("app.rb", ["rb/weak-password-hash"],
     "digest = Digest::MD5.hexdigest(params[:password])\n"),
    ("app.rb", [], "etag = Digest::MD5.hexdigest(File.read(path))\n"),
    ("app.rb", [], "digest = BCrypt::Password.create(params[:password])\n"),

    # --- C / C++ ---
    ("main.c", ["c/unsafe-string"], "void f(char *src) { char buf[64]; strcpy(buf, src); }\n"),
    ("main.c", ["c/unsafe-string"], "void f(void) { char buf[64]; gets(buf); }\n"),
    ("main.c", [], "void f(char *src) { char buf[64]; strncpy(buf, src, sizeof buf); }\n"),
    ("main.c", [], "char *strcpy(char *dst, const char *src);\n"),
    ("main.c", ["c/scanf-unbounded"], "char buf[64]; scanf(\"%s\", buf);\n"),
    ("main.c", [], "char buf[64]; scanf(\"%63s\", buf);\n"),
    ("main.c", [], "int n; scanf(\"%d\", &n);\n"),
    ("main.c", ["c/format-string"], "void f(char *user) { printf(user); }\n"),
    ("main.c", [], "void f(char *user) { printf(\"%s\", user); }\n"),
    ("main.c", [], "void f(void) { printf(\"hello\\n\"); }\n"),
    ("main.c", ["c/insecure-tempfile"], "char *path = tmpnam(NULL);\n"),
    ("main.c", [], "int fd = mkstemp(template_path);\n"),
    ("main.c", ["c/tls-off"], "curl_easy_setopt(curl, CURLOPT_SSL_VERIFYPEER, 0L);\n"),
    ("main.c", [], "curl_easy_setopt(curl, CURLOPT_SSL_VERIFYPEER, 1L);\n"),

    # --- Python extras ---
    ("app.py", ["py/ssti"], "return render_template_string(request.args['tpl'])\n"),
    ("app.py", ["py/ssti"], "return render_template_string(f'<h1>{name}</h1>')\n"),
    ("app.py", [], "return render_template_string('<h1>{{ name }}</h1>', name=name)\n"),
    ("app.py", ["py/zip-slip"], "import tarfile\ntarfile.open(path).extractall(dest)\n"),
    ("app.py", ["py/zip-slip"], "import zipfile\nzipfile.ZipFile(path).extractall(dest)\n"),
    ("app.py", [], "import tarfile\ntarfile.open(path).extractall(dest, filter='data')\n"),
    ("app.py", ["py/redos"], "re.match(r'^(a+)+$', request.args['q'])\n"),
    ("app.py", [], "re.match(r'^[a-z]+$', request.args['q'])\n"),
    ("app.py", [], "re.match(r'^(a+)+$', 'aaaa')\n"),
]
