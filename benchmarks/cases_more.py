"""Labelled corpus for rules_more: (path, expected rules, code).

Every rule has at least one vulnerable and one innocent case; an empty
expected list means the code must produce no findings at all from
``analyze_more``. tests/test_rules_more.py asserts the labels and coverage.
"""

CASES_MORE: list[tuple[str, list[str], str]] = [
    # --- C#: deserialization ---
    ("A.cs", ["cs/unsafe-deserialize"],
     "var fmt = new BinaryFormatter();\nvar obj = fmt.Deserialize(stream);\n"),
    ("A.cs", ["cs/unsafe-deserialize"],
     "var ser = new XmlSerializer(typeof(User));\n"
     "var user = ser.Deserialize(Request.Body);\n"),
    ("A.cs", [],
     "var ser = new XmlSerializer(typeof(User));\n"
     "using var fs = File.OpenRead(\"user.xml\");\nvar user = ser.Deserialize(fs);\n"),
    ("A.cs", [], "// var o = new BinaryFormatter().Deserialize(stream);\n"
                 "var s = \"BinaryFormatter.Deserialize(x)\";\n"),
    # C#: XXE
    ("A.cs", ["cs/xxe"],
     "var settings = new XmlReaderSettings { DtdProcessing = DtdProcessing.Parse };\n"),
    ("A.cs", [],
     "var settings = new XmlReaderSettings { DtdProcessing = DtdProcessing.Prohibit };\n"),
    # C#: SQL injection
    ("A.cs", ["cs/sql-injection"],
     "var cmd = new SqlCommand($\"SELECT * FROM Users WHERE Id = {id}\", conn);\n"),
    ("A.cs", ["cs/sql-injection"],
     "var sql = \"SELECT * FROM Users WHERE Name = '\" + name + \"'\";\n"
     "var cmd = new SqlCommand(sql, conn);\n"),
    ("A.cs", ["cs/sql-injection"],
     "cmd.CommandText = \"DELETE FROM Users WHERE Id = \" + Request.Query[\"id\"];\n"),
    ("A.cs", [],
     "var cmd = new SqlCommand(\"SELECT * FROM Users WHERE Id = @id\", conn);\n"
     "cmd.Parameters.AddWithValue(\"@id\", id);\n"),
    ("A.cs", [], "var cmd = new SqlCommand(\"SELECT \" + \"* FROM Users\", conn);\n"),
    # C#: command injection
    ("A.cs", ["cs/command-injection"],
     "Process.Start(Request.Query[\"cmd\"]);\n"),
    ("A.cs", ["cs/command-injection"],
     "var psi = new ProcessStartInfo(\"cmd.exe\");\n"
     "psi.Arguments = \"/c ping \" + host;\nProcess.Start(psi);\n"),
    ("A.cs", [], "Process.Start(\"notepad.exe\");\n"),
    ("A.cs", [],
     "var psi = new ProcessStartInfo(\"git\", \"status\");\nProcess.Start(psi);\n"),
    # C#: weak crypto
    ("A.cs", ["cs/weak-crypto"], "using var md5 = MD5.Create();\n"),
    ("A.cs", ["cs/weak-crypto"], "var des = new DESCryptoServiceProvider();\n"),
    ("A.cs", ["cs/weak-crypto"], "var hash = HashAlgorithm.Create(\"SHA1\");\n"),
    ("A.cs", [], "using var sha = SHA256.Create();\nusing var aes = Aes.Create();\n"),
    # C#: weak random
    ("A.cs", ["cs/weak-random"],
     "string token = new Random().Next(100000, 999999).ToString();\n"),
    ("A.cs", ["cs/weak-random"],
     "var rng = new Random();\nstring sessionToken = rng.Next().ToString();\n"),
    ("A.cs", [], "int jitter = new Random().Next(100);\n"),
    ("A.cs", [],
     "string token = Convert.ToHexString(RandomNumberGenerator.GetBytes(32));\n"),
    # C#: TLS off
    ("A.cs", ["cs/tls-off"],
     "handler.ServerCertificateValidationCallback = (s, c, ch, e) => true;\n"),
    ("A.cs", ["cs/tls-off"],
     "handler.ServerCertificateValidationCallback =\n"
     "    HttpClientHandler.DangerousAcceptAnyServerCertificateValidator;\n"),
    ("A.cs", [],
     "handler.ServerCertificateValidationCallback =\n"
     "    (s, c, ch, e) => e == SslPolicyErrors.None;\n"),
    # C#: TypeNameHandling
    ("A.cs", ["cs/type-name-handling"],
     "var settings = new JsonSerializerSettings\n"
     "{ TypeNameHandling = TypeNameHandling.All };\n"),
    ("A.cs", ["cs/type-name-handling"],
     "settings.TypeNameHandling = TypeNameHandling.Auto;\n"),
    ("A.cs", [], "settings.TypeNameHandling = TypeNameHandling.None;\n"),
    # C#: Html.Raw
    ("A.cs", ["cs/html-raw"], "@Html.Raw(Model.Bio)\n"),
    ("A.cs", ["cs/html-raw"], "@Html.Raw(Request.Query[\"html\"])\n"),
    ("A.cs", [], "@Html.Raw(\"<b>static</b>\")\n"),
    ("A.cs", [], "@Html.Raw(Html.Encode(Model.Bio))\n"),
    # C#: open redirect
    ("A.cs", ["cs/open-redirect"],
     "public IActionResult Go([FromQuery] string next) => Redirect(next);\n"),
    ("A.cs", ["cs/open-redirect"], "return Redirect(Request.Query[\"next\"]);\n"),
    ("A.cs", [], "return Redirect(\"~/Home/Index\");\n"),
    ("A.cs", [], "return LocalRedirect(next);\n"),
    ("A.cs", [], "return RedirectToAction(\"Index\", \"Home\");\n"),

    # --- Java: deserialization ---
    ("A.java", ["java/unsafe-deserialize"],
     "ObjectInputStream ois = new ObjectInputStream(socket.getInputStream());\n"
     "Object obj = ois.readObject();\n"),
    ("A.java", ["java/unsafe-deserialize"],
     "Object obj = new ObjectInputStream(in).readObject();\n"),
    ("A.java", [],
     "private void readObject(ObjectInputStream in) throws IOException {\n"
     "    in.defaultReadObject();\n}\n"),
    ("A.java", [], "// ois.readObject();\nString s = \"ois.readObject()\";\n"),
    # Java: XXE
    ("A.java", ["java/xxe"],
     "DocumentBuilderFactory factory = DocumentBuilderFactory.newInstance();\n"
     "Document doc = factory.newDocumentBuilder().parse(input);\n"),
    ("A.java", [],
     "DocumentBuilderFactory factory = DocumentBuilderFactory.newInstance();\n"
     "factory.setFeature(\"http://apache.org/xml/features/disallow-doctype-decl\", true);\n"
     "Document doc = factory.newDocumentBuilder().parse(input);\n"),
    # Java: command injection
    ("A.java", ["java/command-injection"],
     "String cmd = request.getParameter(\"cmd\");\n"
     "Runtime.getRuntime().exec(cmd);\n"),
    ("A.java", ["java/command-injection"],
     "new ProcessBuilder(\"sh\", \"-c\", \"ls \" + dir).start();\n"),
    ("A.java", [], "new ProcessBuilder(\"ls\", \"-la\").start();\n"),
    # Java: weak cipher
    ("A.java", ["java/weak-cipher"], "Cipher c = Cipher.getInstance(\"DES/ECB/PKCS5Padding\");\n"),
    ("A.java", ["java/weak-cipher"], "Cipher c = Cipher.getInstance(\"AES/ECB/PKCS5Padding\");\n"),
    ("A.java", [], "Cipher c = Cipher.getInstance(\"AES/GCM/NoPadding\");\n"),
    # Java: weak random
    ("A.java", ["java/weak-random"],
     "String token = String.valueOf(new Random().nextInt(999999));\n"),
    ("A.java", ["java/weak-random"],
     "Random rng = new Random();\nString sessionToken = \"\" + rng.nextLong();\n"),
    ("A.java", [], "int jitter = new Random().nextInt(100);\n"),
    ("A.java", [], "String token = new BigInteger(130, new SecureRandom()).toString(32);\n"),
    # Java: TLS off
    ("A.java", ["java/tls-off"],
     "conn.setHostnameVerifier((hostname, session) -> true);\n"),
    ("A.java", ["java/tls-off"],
     "TrustManager[] trustAll = new TrustManager[] { new X509TrustManager() {\n"
     "    public void checkServerTrusted(X509Certificate[] chain, String auth) {}\n"
     "    public void checkClientTrusted(X509Certificate[] chain, String auth) {}\n"
     "    public X509Certificate[] getAcceptedIssuers() { return null; }\n"
     "} };\n"),
    ("A.java", [],
     "conn.setHostnameVerifier((hostname, session) ->\n"
     "    hostname.equals(\"api.example.com\"));\n"),
    # Java: SQL injection
    ("A.java", ["java/sql-injection"],
     "String sql = \"SELECT * FROM users WHERE name = '\" + name + \"'\";\n"
     "ResultSet rs = stmt.executeQuery(sql);\n"),
    ("A.java", ["java/sql-injection"],
     "PreparedStatement ps = conn.prepareStatement(\n"
     "    \"DELETE FROM users WHERE id = \" + request.getParameter(\"id\"));\n"),
    ("A.java", [],
     "PreparedStatement ps = conn.prepareStatement(\n"
     "    \"SELECT * FROM users WHERE id = ?\");\nps.setLong(1, id);\n"),
    ("A.java", [], "ResultSet rs = stmt.executeQuery(\"SELECT * FROM users\");\n"),
    # Java: path traversal
    ("A.java", ["java/path-traversal"],
     "byte[] data = Files.readAllBytes(Paths.get(request.getParameter(\"file\")));\n"),
    ("A.java", ["java/path-traversal"],
     "String name = request.getParameter(\"file\");\n"
     "String text = Files.readString(Path.of(\"/srv/files/\" + name));\n"),
    ("A.java", [], "byte[] data = Files.readAllBytes(Paths.get(\"config.xml\"));\n"),
    ("A.java", [],
     "String name = Paths.get(request.getParameter(\"file\")).getFileName().toString();\n"
     "byte[] data = Files.readAllBytes(Paths.get(\"/srv/files\", name));\n"),

    # --- Python: open redirect ---
    ("views.py", ["py/open-redirect"],
     "def go(request):\n    return redirect(request.args.get('next'))\n"),
    ("views.py", ["py/open-redirect"],
     "def go(request):\n    nxt = request.GET['next']\n"
     "    return HttpResponseRedirect(nxt)\n"),
    ("views.py", [], "def go(request):\n    return redirect('/dashboard')\n"),
    ("views.py", [],
     "def go(request):\n    nxt = request.GET.get('next', '/')\n"
     "    if url_has_allowed_host_and_scheme(nxt, allowed_hosts={request.get_host()}):\n"
     "        return redirect(nxt)\n    return redirect('/')\n"),
    # Python: mark-safe
    ("views.py", ["py/mark-safe"],
     "def bio(request):\n    return mark_safe(request.POST['bio'])\n"),
    ("views.py", ["py/mark-safe"],
     "def bio(request):\n    return Markup('<b>%s</b>' % request.args['name'])\n"),
    ("views.py", ["py/mark-safe"],
     "def bio(request):\n    return format_html(request.args['tpl'])\n"),
    ("views.py", [], "def bio(request):\n    return mark_safe('<b>static</b>')\n"),
    ("views.py", [],
     "def bio(request):\n    return format_html('<b>{}</b>', request.args['name'])\n"),
    ("views.py", [],
     "def bio(request):\n    return mark_safe(escape(request.POST['bio']))\n"),
    # Python: send_file traversal
    ("views.py", ["py/send-file-traversal"],
     "def download(request):\n"
     "    return send_file(os.path.join(UPLOAD_DIR, request.args['file']))\n"),
    ("views.py", ["py/send-file-traversal"],
     "def download(request):\n    name = request.args.get('file')\n"
     "    return send_file(name)\n"),
    ("views.py", [], "def download(request):\n    return send_file('/srv/report.pdf')\n"),
    ("views.py", [],
     "def download(request):\n"
     "    return send_from_directory(UPLOAD_DIR, request.args['file'])\n"),
    ("views.py", [],
     "def download(request):\n"
     "    name = secure_filename(request.args['file'])\n"
     "    return send_file(os.path.join(UPLOAD_DIR, name))\n"),
    # Python: Django settings
    ("settings.py", ["py/cookie-secure-off"], "SESSION_COOKIE_SECURE = False\n"),
    ("settings.py", ["py/cookie-secure-off"], "CSRF_COOKIE_SECURE = False\n"),
    ("settings.py", [], "SESSION_COOKIE_SECURE = True\nCSRF_COOKIE_SECURE = True\n"),
    ("app.py", [], "SESSION_COOKIE_SECURE = False\n"),
    ("settings.py", ["py/cors-credentials"],
     "CORS_ALLOW_ALL_ORIGINS = True\nCORS_ALLOW_CREDENTIALS = True\n"),
    ("settings.py", [], "CORS_ALLOW_ALL_ORIGINS = True\n"),
    ("settings.py", [],
     "CORS_ALLOWED_ORIGINS = ['https://example.com']\nCORS_ALLOW_CREDENTIALS = True\n"),

    # --- Typosquatting ---
    ("package.json", ["supply/typosquatting"],
     '{\n  "dependencies": {\n    "expresss": "^4.18.0",\n    "lodash": "^4.17.21"\n  }\n}\n'),
    ("package.json", ["supply/typosquatting"],
     '{\n  "dependencies": { "lodahs": "^4.17.21" }\n}\n'),
    ("package.json", [],
     '{\n  "dependencies": { "express": "^4.18.0", "preact": "^10.0.0",\n'
     '    "@angular/core": "^17.0.0", "enquirer": "^2.4.0" }\n}\n'),
    ("requirements.txt", ["supply/typosquatting"], "reqests==2.31.0\nflask==3.0.0\n"),
    ("requirements.txt", ["supply/typosquatting"], "reqeusts>=2.0\n"),
    ("requirements.txt", ["supply/typosquatting"], "djangoo==5.0\n"),
    ("requirements.txt", [],
     "requests==2.31.0\nFlask==3.0.0\npython_dotenv==1.0.0\n"
     "scikit_learn==1.4.0\npanda==0.3.1\nattr==0.3.2\ntoml==0.10.2\n"
     "psycopg==3.1.0\nboto==2.49.0\n"),
    ("requirements-dev.txt", ["supply/typosquatting"], "pytes==8.0\n"),

    # --- GitLab CI ---
    (".gitlab-ci.yml", ["gitlab/script-injection"],
     "build:\n  script:\n    - echo $CI_COMMIT_MESSAGE\n"),
    (".gitlab-ci.yml", ["gitlab/script-injection"],
     "build:\n  before_script:\n    - echo ${CI_MERGE_REQUEST_TITLE} | tee title.txt\n"),
    (".gitlab-ci.yml", [],
     "build:\n  script:\n    - echo \"$CI_COMMIT_MESSAGE\"\n"
     "    - echo \"$CI_JOB_NAME\"\n"),
    (".gitlab-ci.yml", ["gitlab/unpinned-image"],
     "image: alpine\n\nbuild:\n  script: echo hi\n"),
    (".gitlab-ci.yml", ["gitlab/unpinned-image"],
     "build:\n  image: node:latest\n  script: npm test\n"),
    (".gitlab-ci.yml", ["gitlab/unpinned-image"],
     "build:\n  services:\n    - name: postgres\n  script: echo hi\n"),
    (".gitlab-ci.yml", [],
     "image: alpine:3.19\n\nbuild:\n  services:\n    - name: postgres:16\n"
     "  script: echo hi\n"),
    (".gitlab-ci.yml", [],
     "build:\n  image: registry.example.com:5000/team/app@sha256:"
     + "a" * 64 + "\n  script: echo hi\n"),
    (".gitlab-ci.yml", ["gitlab/curl-pipe-shell"],
     "build:\n  before_script:\n    - curl -sSL https://example.com/install.sh | sh\n"
     "  script: echo hi\n"),
    (".gitlab-ci.yml", [],
     "build:\n  before_script:\n    - curl -sSL -o install.sh https://example.com/install.sh\n"
     "  script: echo hi\n"),
]
