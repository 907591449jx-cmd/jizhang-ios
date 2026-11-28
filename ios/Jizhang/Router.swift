import Foundation
import CommonCrypto
import Security

class Router {
    private let fm = FileManager.default
    private let docs: URL
    private let seed: URL
    private let www: URL
    private let sessionsFile: URL
    private let tmpDir: URL

    init() {
        docs = fm.urls(for: .documentDirectory, in: .userDomainMask)[0].appendingPathComponent("data", isDirectory: true)
        guard let seedURL = Bundle.main.url(forResource: "seed", withExtension: nil, subdirectory: "data"),
              let wwwURL = Bundle.main.url(forResource: "www", withExtension: nil) else {
            fatalError("App 资源缺失：data/seed 或 www 没有打进 bundle，检查 project.yml 的 resources 配置")
        }
        seed = seedURL
        www = wwwURL
        sessionsFile = docs.appendingPathComponent("sessions.json")
        tmpDir = docs.appendingPathComponent("tmp", isDirectory: true)
        if !fm.fileExists(atPath: docs.path) { try? fm.createDirectory(at: docs, withIntermediateDirectories: true) }
        if !fm.fileExists(atPath: tmpDir.path) { try? fm.createDirectory(at: tmpDir, withIntermediateDirectories: true) }
        if let files = try? fm.contentsOfDirectory(at: seed, includingPropertiesForKeys: nil) {
            for src in files {
                let dst = docs.appendingPathComponent(src.lastPathComponent)
                if !fm.fileExists(atPath: dst.path) { try? fm.copyItem(at: src, to: dst) }
            }
        }
    }

    var remoteBase: String {
        get { UserDefaults.standard.string(forKey: "remoteBase") ?? "" }
    }

    func route(_ req: HTTPReq) -> HTTPResp {
        if !req.path.hasPrefix("/api/") {
            return serveStatic(req.path, headers: req.headers)
        }
        if !remoteBase.isEmpty {
            if let r = forward(req) {
                // 本地签发的 sid 远端不认识：401/403 时降级到本地，别把用户登出
                if r.status == 401 || r.status == 403,
                   let sid = req.cookie.flatMap(sidFromCookie), sessions()[sid] != nil {
                    return handleAPI(req)
                }
                return r
            }
        }
        return handleAPI(req)
    }

    // MARK: - 在线转发

    private func forward(_ req: HTTPReq) -> HTTPResp? {
        guard let base = URL(string: remoteBase), var comps = URLComponents(string: req.path) else { return nil }
        var items = req.query.map { URLQueryItem(name: $0.key, value: $0.value) }
        // 自带发布网关要求每个请求带 sharecode，否则返回 403 页面
        if !items.contains(where: { $0.name == "sharecode" }),
           let sc = UserDefaults.standard.string(forKey: "sharecode"), !sc.isEmpty {
            items.append(URLQueryItem(name: "sharecode", value: sc))
        }
        comps.queryItems = items.isEmpty ? nil : items
        guard let url = comps.url(relativeTo: base) else { return nil }
        var out = URLRequest(url: url, cachePolicy: .useProtocolCachePolicy, timeoutInterval: 4)
        out.httpMethod = req.method
        out.httpBody = req.body.isEmpty ? nil : req.body
        for (k, v) in req.headers where ["content-type", "cookie", "x-filename"].contains(k) {
            out.setValue(v, forHTTPHeaderField: k)
        }
        let sem = DispatchSemaphore(value: 0)
        var got: (Data?, HTTPURLResponse?)?
        URLSession.shared.dataTask(with: out) { d, r, _ in
            got = (d, r as? HTTPURLResponse)
            sem.signal()
        }.resume()
        if sem.wait(timeout: .now() + 5) == .timedOut { return nil }
        guard let (data, resp) = got, let http = resp else { return nil }
        var h: [String: String] = [:]
        if let ct = http.allHeaderFields["Content-Type"] as? String { h["Content-Type"] = ct }
        if let sc = http.allHeaderFields["Set-Cookie"] as? String {
            h["Set-Cookie"] = sc
            if let sid = sidFromCookie(sc) {
                var s = sessions()
                // 优先用请求携带的旧 sid 反查（远端刷新会话），否则从登录 body 取
                var email: String? = req.cookie.flatMap(sidFromCookie).flatMap { s[$0] as? String }
                if email == nil,
                   let obj = try? JSONSerialization.jsonObject(with: req.body),
                   let dict = obj as? [String: Any] {
                    email = dict["email"] as? String
                }
                if let e = email { s[sid] = e; saveSessions(s) }
            }
        }
        if let cd = http.allHeaderFields["Content-Disposition"] as? String { h["Content-Disposition"] = cd }
        return HTTPResp(status: http.statusCode, headers: h, body: data ?? Data())
    }

    // MARK: - 静态资源

    private func serveStatic(_ path: String, headers: [String: String]) -> HTTPResp {
        var p = path
        if p == "/" || p == "/index.html" { p = "/index.html" }
        else if p == "/enter" { p = "/enter.html" }
        else if p == "/admin" || p == "/admin/" { p = "/admin.html" }
        if p == "/manifest.json" {
            let m: [String: Any] = [
                "name": "发票记账本", "short_name": "发票记账本",
                "description": "记录每一笔加油支出", "start_url": "/?sharecode=HAGD7YOTNG",
                "scope": "/", "display": "standalone", "orientation": "portrait",
                "background_color": "#FFC60A", "theme_color": "#FFC60A",
                "icons": [["src": "icon-180.png?sharecode=HAGD7YOTNG", "sizes": "180x180", "type": "image/png", "purpose": "any"]]
            ]
            return .json(m, extra: ["Content-Type": "application/manifest+json"])
        }
        let clean = p.trimmingCharacters(in: CharacterSet(charactersIn: "/"))
        guard !clean.contains("..") else { return HTTPResp(status: 404) }
        let file = www.appendingPathComponent(clean)
        guard fm.fileExists(atPath: file.path), let data = try? Data(contentsOf: file) else {
            return HTTPResp(status: 404)
        }
        let ext = (file.pathExtension as NSString).lowercased()
        let type: String
        switch ext {
        case "html": type = "text/html; charset=utf-8"
        case "png": type = "image/png"
        case "ico": type = "image/x-icon"
        case "js": type = "text/javascript"
        case "css": type = "text/css; charset=utf-8"
        default: type = "application/octet-stream"
        }
        var h = ["Content-Type": type, "Cache-Control": ext == "png" ? "public, max-age=604800" : "no-cache"]
        if let a = FileManager.default.attributesOfItem(atPath: file.path),
           let size = a[.size] as? NSNumber, let date = a[.modificationDate] as? Date {
            h["ETag"] = "W/\"\(size.stringValue)-\(Int(date.timeIntervalSince1970))\""
        }
        if let inm = headers["if-none-match"], inm.contains(h["ETag"] ?? "#") {
            return HTTPResp(status: 304, headers: ["ETag": h["ETag"]!, "Cache-Control": h["Cache-Control"]!])
        }
        return HTTPResp(status: 200, headers: h, body: data)
    }

    // MARK: - 本地 API

    private func handleAPI(_ req: HTTPReq) -> HTTPResp {
        let p = req.path
        if p == "/api/register" && req.method == "POST" { return register(req) }
        if p == "/api/login" && req.method == "POST" { return login(req) }
        if p == "/api/me" && req.method == "GET" { return me(req) }
        if p == "/api/logout" && req.method == "POST" { return logout(req) }
        if p == "/api/data" { return data(req) }
        if p == "/api/export" && req.method == "POST" { return export(req) }
        if p.hasPrefix("/api/dl/") && req.method == "GET" { return download(req) }
        if p.hasPrefix("/api/admin/") { return admin(req) }
        if p == "/api/update-html" && req.method == "POST" { return .json(["ok": true]) }
        if p == "/api/html-meta" && req.method == "GET" { return .json(["ok": true, "updatedAt": 0, "size": 0]) }
        return .json(["ok": false, "msg": "离线模式不支持该操作"], status: 404)
    }

    private func userData(_ email: String) -> URL { docs.appendingPathComponent("u_" + md5(email) + ".json") }
    private func tombFile(_ email: String) -> URL { docs.appendingPathComponent("t_" + md5(email) + ".json") }

    private func users() -> [String: Any] {
        readJSON(docs.appendingPathComponent("users.json")) ?? [:]
    }

    private func saveUsers(_ u: [String: Any]) {
        writeJSON(docs.appendingPathComponent("users.json"), u)
    }

    private func sessions() -> [String: Any] { readJSON(sessionsFile) ?? [:] }
    private func saveSessions(_ s: [String: Any]) { writeJSON(sessionsFile, s) }

    private func sidFromCookie(_ c: String) -> String? {
        for part in c.split(separator: ";") {
            let kv = part.split(separator: "=", maxSplits: 1)
            if kv.count == 2 && String(kv[0]).trimmingCharacters(in: .whitespaces) == "sid" {
                return String(kv[1]).trimmingCharacters(in: .whitespaces)
            }
        }
        return nil
    }

    private func currentEmail(_ req: HTTPReq) -> String? {
        guard let c = req.cookie, let sid = sidFromCookie(c) else { return nil }
        return sessions()[sid] as? String
    }

    private func setCookie(_ sid: String) -> [String: String] {
        ["Set-Cookie": "sid=\(sid); HttpOnly; Path=/; Max-Age=31536000; SameSite=Lax"]
    }

    private func newSession(_ email: String) -> String {
        var s = sessions()
        let t = randomHex(24)
        s[t] = email
        saveSessions(s)
        return t
    }

    private func register(_ req: HTTPReq) -> HTTPResp {
        let j = jsonBody(req)
        let email = j["email"] as? String ?? ""
        let pw = j["password"] as? String ?? ""
        guard email.contains("@"), email.contains("."), pw.count >= 6 else {
            return .json(["ok": false, "msg": "请输入有效邮箱，密码至少6位"], status: 400)
        }
        var u = users()
        guard u[email] == nil else { return .json(["ok": false, "msg": "该邮箱已注册"], status: 400) }
        u[email] = ["pw": hashPW(pw), "created": nowMS(), "status": "pending"]
        saveUsers(u)
        return .json(["ok": true, "pending": true], extra: setCookie(newSession(email)))
    }

    private func login(_ req: HTTPReq) -> HTTPResp {
        let j = jsonBody(req)
        let email = j["email"] as? String ?? ""
        let pw = j["password"] as? String ?? ""
        guard let rec = users()[email] as? [String: Any], verifyPW(pw, rec["pw"] as? String ?? "") else {
            return .json(["ok": false, "msg": "邮箱或密码错误"], status: 400)
        }
        let admin = rec["admin"] as? Bool ?? false
        return .json(["ok": true, "status": effectiveStatus(rec), "admin": admin], extra: setCookie(newSession(email)))
    }

    private func me(_ req: HTTPReq) -> HTTPResp {
        guard let email = currentEmail(req), let rec = users()[email] as? [String: Any] else {
            return .json(["ok": false], status: 401)
        }
        let admin = rec["admin"] as? Bool ?? false
        let created = (rec["created"] as? NSNumber)?.doubleValue ?? 0
        return .json(["ok": true, "email": email, "admin": admin, "status": effectiveStatus(rec),
                      "trialEnd": created + 6 * 3600 * 1000, "now": nowMS()])
    }

    private func logout(_ req: HTTPReq) -> HTTPResp {
        if let c = req.cookie {
            for part in c.split(separator: ";") {
                let kv = part.split(separator: "=", maxSplits: 1)
                if kv.count == 2 && String(kv[0]).trimmingCharacters(in: .whitespaces) == "sid" {
                    var s = sessions()
                    s.removeValue(forKey: String(kv[1]).trimmingCharacters(in: .whitespaces))
                    saveSessions(s)
                }
            }
        }
        return .json(["ok": true], extra: ["Set-Cookie": "sid=; Path=/; Max-Age=0"])
    }

    private func data(_ req: HTTPReq) -> HTTPResp {
        guard let email = currentEmail(req) else { return .json(["ok": false], status: 401) }
        let uf = userData(email)
        let tf = tombFile(email)
        if req.method == "GET" {
            var d = readJSON(uf) ?? [:]
            let tomb = readJSON(tf) ?? [:]
            var deletedAt: [String: Any] = [:]
            for (k, v) in tomb {
                if let n = (v as? NSNumber)?.doubleValue, n > 0 { deletedAt[k] = n }
            }
            if var log = d["fuel_log_v1"] as? [[String: Any]] {
                log = log.filter { !(deletedAt[$0["id"] as? String ?? ""] != nil) }
                d["fuel_log_v1"] = log
            }
            return .json(["ok": true, "email": email, "data": d,
                          "deleted": Array(deletedAt.keys), "deletedAt": deletedAt, "now": nowMS()])
        }
        if req.method == "POST" {
            let j = jsonBody(req)
            guard let d = j["data"] as? [String: Any] else { return .json(["ok": false], status: 400) }
            writeJSON(uf, d)
            var tomb = readJSON(tf) ?? [:]
            if let ids = j["deletedIds"] as? [[String: Any]] {
                for item in ids {
                    guard let id = item["id"] as? String, !id.isEmpty else { continue }
                    if tomb[id] != nil { continue }
                    tomb[id] = item["at"]
                }
            }
            if j["resetTombstones"] as? Bool == true || j["replaceAll"] as? Bool == true { tomb = [:] }
            writeJSON(tf, tomb)
            return .json(["ok": true, "now": nowMS()])
        }
        return .json(["ok": false], status: 405)
    }

    private func export(_ req: HTTPReq) -> HTTPResp {
        guard currentEmail(req) != nil else { return .json(["ok": false], status: 401) }
        guard !req.body.isEmpty, req.body.count <= 20_000_000 else { return .json(["ok": false], status: 400) }
        let t = randomHex(10)
        try? req.body.write(to: tmpDir.appendingPathComponent(t + ".bin"))
        let name = req.headers["x-filename"]?.removingPercentEncoding ?? "export.bin"
        writeJSON(tmpDir.appendingPathComponent(t + ".json"), ["name": name])
        return .json(["ok": true, "url": "/api/dl/" + t])
    }

    private func download(_ req: HTTPReq) -> HTTPResp {
        guard let email = currentEmail(req) else { return .json(["ok": false], status: 401) }
        let t = String(req.path.dropFirst("/api/dl/".count)).filter { $0.isHexDigit }
        let bin = tmpDir.appendingPathComponent(t + ".bin")
        let meta = tmpDir.appendingPathComponent(t + ".json")
        guard !t.isEmpty, fm.fileExists(atPath: bin.path), let d = try? Data(contentsOf: bin) else {
            return HTTPResp(status: 404)
        }
        let name = (readJSON(meta)?["name"] as? String) ?? "export.bin"
        let isCsv = name.lowercased().hasSuffix(".csv")
        return .data(d, type: isCsv ? "text/csv; charset=utf-8" : "application/octet-stream",
                     extra: ["Content-Disposition": "attachment; filename=\"export\(isCsv ? ".csv" : ".json")\"",
                             "Cache-Control": "no-store"])
    }

    private func admin(_ req: HTTPReq) -> HTTPResp {
        guard let email = currentEmail(req), let rec = users()[email] as? [String: Any], rec["admin"] as? Bool == true else {
            return .json(["ok": false], status: 403)
        }
        let p = req.path
        var u = users()
        if p == "/api/admin/users" && req.method == "GET" {
            let out: [[String: Any]] = u.map { kv in
                let k = kv.key
                let v = kv.value
                var r: [String: Any] = ["email": k]
                if let d = v as? [String: Any] {
                    for key in ["created", "admin", "status", "note"] { if let x = d[key] { r[key] = x } }
                }
                return r
            }
            return .json(["ok": true, "users": out])
        }
        let j = jsonBody(req)
        if p == "/api/admin/approve" && req.method == "POST", let e = j["email"] as? String, var r = u[e] as? [String: Any] {
            r["status"] = "approved"; u[e] = r; saveUsers(u); return .json(["ok": true])
        }
        if p == "/api/admin/reset" && req.method == "POST", let e = j["email"] as? String, var r = u[e] as? [String: Any], let pw = j["password"] as? String {
            r["pw"] = hashPW(pw); u[e] = r; saveUsers(u); return .json(["ok": true])
        }
        if p == "/api/admin/delete" && req.method == "POST", let e = j["email"] as? String {
            u.removeValue(forKey: e); saveUsers(u)
            try? fm.removeItem(at: userData(e)); try? fm.removeItem(at: tombFile(e))
            return .json(["ok": true])
        }
        if p == "/api/admin/note" && req.method == "POST", let e = j["email"] as? String, var r = u[e] as? [String: Any] {
            r["note"] = j["note"] ?? ""; u[e] = r; saveUsers(u); return .json(["ok": true])
        }
        if p == "/api/admin/backup" && req.method == "GET" { return .json(["ok": true, "data": readJSON(userData(email)) ?? [:]]) }
        if p == "/api/admin/backups" && req.method == "GET" { return .json(["ok": true, "items": []]) }
        if p == "/api/admin/backup-now" && req.method == "POST" { return .json(["ok": true]) }
        return .json(["ok": false], status: 404)
    }

    // MARK: - 工具

    private func effectiveStatus(_ rec: [String: Any]) -> String {
        if rec["admin"] as? Bool == true { return "approved" }
        let s = rec["status"] as? String ?? "approved"
        if s == "approved" { return "approved" }
        let created = (rec["created"] as? NSNumber)?.doubleValue ?? 0
        return nowMS() - created < 6 * 3600 * 1000 ? "trial" : "pending"
    }

    private func jsonBody(_ req: HTTPReq) -> [String: Any] {
        (try? JSONSerialization.jsonObject(with: req.body)) as? [String: Any] ?? [:]
    }

    private func readJSON(_ url: URL) -> [String: Any]? {
        guard let d = try? Data(contentsOf: url) else { return nil }
        return (try? JSONSerialization.jsonObject(with: d)) as? [String: Any]
    }

    private func writeJSON(_ url: URL, _ obj: Any) {
        guard let d = try? JSONSerialization.data(withJSONObject: obj, options: [.prettyPrinted]) else { return }
        try? d.write(to: url, options: .atomic)
    }

    private func hashPW(_ pw: String) -> String {
        let salt = randomHex(16)
        return salt + ":" + Scrypt.hash(password: pw, salt: salt)
    }

    private func verifyPW(_ pw: String, _ stored: String) -> Bool {
        let parts = stored.split(separator: ":", maxSplits: 1)
        guard parts.count == 2 else { return false }
        return Scrypt.hash(password: pw, salt: String(parts[0])) == String(parts[1])
    }

    private func md5(_ s: String) -> String {
        var digest = [UInt8](repeating: 0, count: 16)
        let d = Array(s.utf8)
        CC_MD5(d, UInt32(d.count), &digest)
        return digest.map { String(format: "%02x", $0) }.joined()
    }

    private func randomHex(_ n: Int) -> String {
        var bytes = [UInt8](repeating: 0, count: n)
        _ = SecRandomCopyBytes(kSecRandomDefault, n, &bytes)
        return bytes.map { String(format: "%02x", $0) }.joined()
    }

    private func nowMS() -> Int64 { Int64(Date().timeIntervalSince1970 * 1000) }
}
