import Foundation
import CommonCrypto
import Security

class Router {
    private let fm = FileManager.default
    private let docs: URL
    private let seed: URL
    private let www: URL
    private let sessionsFile: URL
    private let cloudSidFile: URL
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
        cloudSidFile = docs.appendingPathComponent("cloud_sids.json")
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
        // 退出登录：云端和本机会话都要清。只转发云端的话，本地 sessions 里那个 sid 还活着，
        // 下次 /api/me 拿到 401 就会落到它上面，用户看起来"退不出去"（重开还是登录态）。
        // 返回的清除指令也用本地域发，避免云端 Set-Cookie 因 Domain 不匹配被浏览器丢掉。
        if req.path == "/api/logout" && req.method == "POST" {
            if !remoteBase.isEmpty { _ = forward(req) }
            return logout(req)
        }
        if !remoteBase.isEmpty {
            if let r = forward(req) {
                // 只有"本地签发的会话"才降级：云端签发的 sid 过期就该让前端重新登录，
                // 否则会静默落到本地数据上——界面正常但账目只写本机，多设备永远同步不上。
                if r.status == 401 || r.status == 403,
                   let sid = req.cookie.flatMap(sidFromCookie), !sid.isEmpty,
                   sessions()[sid] != nil, cloudSids()[sid] == nil {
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
                if let e = email, !sid.isEmpty {
                    s[sid] = e
                    saveSessions(s)
                    markCloudSid(sid)   // 记下来源：云端签发的会话过期后不降级本地
                }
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
                "name": "加油账本", "short_name": "加油账本",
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
        let ext = file.pathExtension.lowercased()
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
        if let a = try? FileManager.default.attributesOfItem(atPath: file.path),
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

    /// 记录哪些 sid 是云端签发的：这些会话在云端返回 401 时不能降级到本地，
    /// 否则用户会以为还在同步，其实数据只落在本机。
    private func cloudSids() -> [String: Any] { readJSON(cloudSidFile) ?? [:] }
    private func markCloudSid(_ sid: String) {
        guard !sid.isEmpty else { return }
        var m = cloudSids()
        m[sid] = 1
        writeJSON(cloudSidFile, m)
    }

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
        var s = sessions()
        var cs = cloudSids()
        if let c = req.cookie, let sid = sidFromCookie(c), !sid.isEmpty {
            s.removeValue(forKey: sid)
            cs.removeValue(forKey: sid)
        }
        s.removeValue(forKey: "")   // 转发云端清除指令时可能被写进空键，一并清掉
        cs.removeValue(forKey: "")
        saveSessions(s)
        writeJSON(cloudSidFile, cs)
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
        // 导出用的临时文件只服务这一次下载，取完就删，否则每导出一次就在 tmp 里留两份永不回收
        try? fm.removeItem(at: bin)
        try? fm.removeItem(at: meta)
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
            // 前端读的是 list，且需要 records/open/invoiced/updated 做统计展示
            return .json(["ok": true, "list": adminUserList(u)])
        }
        let j = jsonBody(req)
        if p == "/api/admin/user" && req.method == "GET" {
            guard let e = req.query["email"], !e.isEmpty else {
                return .json(["ok": false, "msg": "缺少 email"], status: 400)
            }
            guard u[e] != nil else { return .json(["ok": false, "msg": "用户不存在"], status: 404) }
            return .json(["ok": true, "data": readJSON(userData(e)) ?? [:]])
        }
        if p == "/api/admin/approve" && req.method == "POST", let e = j["email"] as? String, var r = u[e] as? [String: Any] {
            r["status"] = j["status"] as? String ?? "approved"; u[e] = r; saveUsers(u); return .json(["ok": true])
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
        // 单用户备份：必须返回文件流，前端用 blob 直接保存
        if p == "/api/admin/backup" && req.method == "GET" {
            guard let e = req.query["email"], !e.isEmpty, u[e] != nil else {
                return .json(["ok": false, "msg": "用户不存在"], status: 404)
            }
            let payload = backupPayload(e)
            let data = (try? JSONSerialization.data(withJSONObject: payload)) ?? Data("{}".utf8)
            let name = "加油账本备份_" + e.replacingOccurrences(of: "@", with: "_") + ".json"
            let allowed = CharacterSet(charactersIn: "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-._~")
            let enc = name.addingPercentEncoding(withAllowedCharacters: allowed) ?? "backup.json"
            return .data(data, type: "application/octet-stream",
                         extra: ["Content-Disposition": "attachment; filename=\"backup.json\"; filename*=UTF-8''\(enc)"])
        }
        // 全部用户打包成 zip
        if p == "/api/admin/backup-all" && req.method == "GET" {
            var entries: [(String, Data)] = []
            for e in u.keys {
                let payload = backupPayload(e)
                if let d = try? JSONSerialization.data(withJSONObject: payload, options: [.prettyPrinted]) {
                    entries.append((e.replacingOccurrences(of: "@", with: "_") + ".json", d))
                }
            }
            let zip = makeZip(entries)
            let df = DateFormatter()
            df.dateFormat = "yyyyMMdd"
            let name = "加油账本备份_\(df.string(from: Date())).zip"
            let allowed = CharacterSet(charactersIn: "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-._~")
            let enc = name.addingPercentEncoding(withAllowedCharacters: allowed) ?? "backup.zip"
            return .data(zip, type: "application/zip",
                         extra: ["Content-Disposition": "attachment; filename=\"backup.zip\"; filename*=UTF-8''\(enc)"])
        }
        // 自动备份：列表 / 立即备份 / 下载 / 删除
        if p == "/api/admin/backups" && req.method == "GET" {
            let (list, last) = backupsList()
            return .json(["ok": true, "list": list, "days": 3, "keep": 5, "hour": 3, "last": last])
        }
        if p == "/api/admin/backup-now" && req.method == "POST" {
            guard let name = makeBackupNow(users: u) else {
                return .json(["ok": false, "msg": "备份失败"], status: 500)
            }
            return .json(["ok": true, "name": name])
        }
        if p == "/api/admin/backups/download" && req.method == "GET" {
            guard let name = req.query["name"], !name.isEmpty,
                  !name.contains("/"), !name.contains("..") else {
                return .json(["ok": false, "msg": "文件名非法"], status: 400)
            }
            let f = backupsDir.appendingPathComponent(name)
            guard let data = try? Data(contentsOf: f) else { return .json(["ok": false], status: 404) }
            let allowed = CharacterSet(charactersIn: "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-._~")
            let enc = name.addingPercentEncoding(withAllowedCharacters: allowed) ?? "backup.zip"
            return .data(data, type: "application/zip",
                         extra: ["Content-Disposition": "attachment; filename=\"backup.zip\"; filename*=UTF-8''\(enc)"])
        }
        if p == "/api/admin/backups/del" && req.method == "POST", let name = j["name"] as? String {
            guard !name.isEmpty, !name.contains("/"), !name.contains("..") else {
                return .json(["ok": false, "msg": "文件名非法"], status: 400)
            }
            try? fm.removeItem(at: backupsDir.appendingPathComponent(name))
            return .json(["ok": true])
        }
        return .json(["ok": false], status: 404)
    }

    // MARK: - 工具

    private func effectiveStatus(_ rec: [String: Any]) -> String {
        if rec["admin"] as? Bool == true { return "approved" }
        let s = rec["status"] as? String ?? "approved"
        if s == "approved" { return "approved" }
        let created = (rec["created"] as? NSNumber)?.int64Value ?? 0
        return nowMS() - created < 6 * 3600 * 1000 ? "trial" : "pending"
    }

    private func jsonBody(_ req: HTTPReq) -> [String: Any] {
        (try? JSONSerialization.jsonObject(with: req.body)) as? [String: Any] ?? [:]
    }

    // MARK: - 管理后台辅助

    private var backupsDir: URL { docs.appendingPathComponent("backups", isDirectory: true) }

    /// 用户列表：补齐 records/open/invoiced/updated（前端拿这些做统计）
    private func adminUserList(_ u: [String: Any]) -> [[String: Any]] {
        var list: [[String: Any]] = []
        for (k, v) in u {
            guard let d = v as? [String: Any] else { continue }
            if d["hidden"] as? Bool == true { continue }
            let f = userData(k)
            var records = 0, invoiced = 0
            var updated: Double = 0
            if let data = readJSON(f) {
                if let arr = data["fuel_log_v1"] as? [[String: Any]] {
                    records = arr.count
                    for r in arr {
                        let inv = r["inv"]
                        let isInv = (inv as? Bool) == true || (inv as? Int) == 1
                            || (inv as? String) == "1" || (inv as? String) == "true"
                        if isInv { invoiced += 1 }
                    }
                }
                if let attrs = try? fm.attributesOfItem(atPath: f.path),
                   let m = attrs[.modificationDate] as? Date {
                    updated = m.timeIntervalSince1970 * 1000
                }
            }
            list.append([
                "email": k, "records": records, "open": records - invoiced,
                "invoiced": invoiced, "updated": updated,
                "created": d["created"] ?? 0,
                "status": d["status"] ?? "approved",
                "note": d["note"] ?? "",
                "admin": (d["admin"] as? Bool) ?? false
            ])
        }
        list.sort { (($0["updated"] as? Double) ?? 0) > (($1["updated"] as? Double) ?? 0) }
        return list
    }

    /// 单用户备份内容，字段与网页版一致（v5）
    private func backupPayload(_ email: String) -> [String: Any] {
        let d = readJSON(userData(email)) ?? [:]
        return [
            "v": 5,
            "db": d["fuel_log_v1"] ?? [],
            "acc": d["fuel_acc_v1"] ?? [],
            "reg": d["fuel_reg_v1"] ?? [],
            "use": d["fuel_use_v1"] ?? [:],
            "city": d["fuel_city_v1"] ?? NSNull(),
            "bal": d["fuel_bal_v1"] ?? NSNull()
        ]
    }

    private func backupsList() -> ([[String: Any]], Double) {
        try? fm.createDirectory(at: backupsDir, withIntermediateDirectories: true)
        var out: [[String: Any]] = []
        var last: Double = 0
        if let items = try? fm.contentsOfDirectory(at: backupsDir, includingPropertiesForKeys: [.fileSizeKey, .contentModificationDateKey]) {
            for u in items where u.pathExtension == "zip" {
                let v = try? u.resourceValues(forKeys: [.fileSizeKey, .contentModificationDateKey])
                let size = v?.fileSize ?? 0
                let m = (v?.contentModificationDate?.timeIntervalSince1970 ?? 0) * 1000
                out.append(["name": u.lastPathComponent, "size": size, "time": m])
                if m > last { last = m }
            }
        }
        out.sort { (($0["time"] as? Double) ?? 0) > (($1["time"] as? Double) ?? 0) }
        return (out, last)
    }

    /// 立即生成一份备份到本机 backups 目录，并保留最近 5 份
    private func makeBackupNow(users u: [String: Any]) -> String? {
        try? fm.createDirectory(at: backupsDir, withIntermediateDirectories: true)
        var entries: [(String, Data)] = []
        for e in u.keys {
            if let d = try? JSONSerialization.data(withJSONObject: backupPayload(e), options: [.prettyPrinted]) {
                entries.append((e.replacingOccurrences(of: "@", with: "_") + ".json", d))
            }
        }
        let df = DateFormatter()
        df.dateFormat = "yyyyMMdd_HHmmss"
        let name = "加油账本备份_\(df.string(from: Date())).zip"
        guard (try? makeZip(entries).write(to: backupsDir.appendingPathComponent(name))) != nil else { return nil }
        // 只留最近 5 份
        let (list, _) = backupsList()
        if list.count > 5 {
            for b in list.dropFirst(5) {
                if let n = b["name"] as? String { try? fm.removeItem(at: backupsDir.appendingPathComponent(n)) }
            }
        }
        return name
    }

    /// 最小 ZIP（store 模式，UTF-8 文件名标志已置位）
    private func makeZip(_ entries: [(String, Data)]) -> Data {
        let cal = Calendar(identifier: .gregorian)
        let now = Date()
        let dv = UInt16(((cal.component(.year, from: now) - 1980) << 9)
                        | (cal.component(.month, from: now) << 5)
                        | cal.component(.day, from: now))
        let tv = UInt16((cal.component(.hour, from: now) << 11)
                        | (cal.component(.minute, from: now) << 5)
                        | (cal.component(.second, from: now) / 2))
        var tvl = tv.littleEndian, dvl = dv.littleEndian
        let zipTime: [UInt8] = withUnsafeBytes(of: tvl) { Array($0) } + withUnsafeBytes(of: dvl) { Array($0) }
        let flag: [UInt8] = [0x00, 0x08]
        let out = NSMutableData()
        var central: [(String, UInt32, UInt32, UInt32)] = []
        for (name, content) in entries {
            let nb = Data(name.utf8)
            let crc = crc32(content)
            let offset = UInt32(out.length)
            var local = Data([0x50, 0x4b, 0x03, 0x04, 20, 0])
            local.append(contentsOf: flag)
            local.append(contentsOf: [0, 0])
            local.append(contentsOf: zipTime)
            var cr = crc.littleEndian, sz = UInt32(content.count).littleEndian
            var nl = UInt16(nb.count).littleEndian
            local.append(contentsOf: withUnsafeBytes(of: cr) { Array($0) })
            local.append(contentsOf: withUnsafeBytes(of: sz) { Array($0) })
            local.append(contentsOf: withUnsafeBytes(of: sz) { Array($0) })
            local.append(contentsOf: withUnsafeBytes(of: nl) { Array($0) })
            local.append(contentsOf: [0, 0])
            local.append(nb)
            local.append(content)
            out.append(local)
            central.append((name, crc, UInt32(content.count), offset))
        }
        let centralStart = UInt32(out.length)
        for (name, crc, size, offset) in central {
            let nb = Data(name.utf8)
            var cd = Data([0x50, 0x4b, 0x01, 0x02, 20, 0, 20, 0])
            cd.append(contentsOf: flag)
            cd.append(contentsOf: [0, 0])
            cd.append(contentsOf: zipTime)
            var cr = crc.littleEndian, sz = size.littleEndian, off = offset.littleEndian
            var nl = UInt16(nb.count).littleEndian
            cd.append(contentsOf: withUnsafeBytes(of: cr) { Array($0) })
            cd.append(contentsOf: withUnsafeBytes(of: sz) { Array($0) })
            cd.append(contentsOf: withUnsafeBytes(of: sz) { Array($0) })
            cd.append(contentsOf: withUnsafeBytes(of: nl) { Array($0) })
            cd.append(contentsOf: [0, 0, 0, 0, 0, 0])
            cd.append(contentsOf: withUnsafeBytes(of: UInt32(0).littleEndian) { Array($0) })
            cd.append(contentsOf: withUnsafeBytes(of: off) { Array($0) })
            cd.append(nb)
            out.append(cd)
        }
        let centralSize = UInt32(out.length) - centralStart
        var end = Data([0x50, 0x4b, 0x05, 0x06, 0, 0, 0, 0])
        var cn = UInt16(central.count).littleEndian
        var cs = centralSize.littleEndian, co = centralStart.littleEndian
        end.append(contentsOf: withUnsafeBytes(of: cn) { Array($0) })
        end.append(contentsOf: withUnsafeBytes(of: cn) { Array($0) })
        end.append(contentsOf: withUnsafeBytes(of: cs) { Array($0) })
        end.append(contentsOf: withUnsafeBytes(of: co) { Array($0) })
        end.append(contentsOf: [0, 0])
        out.append(end)
        return out as Data
    }

    private func crc32(_ data: Data) -> UInt32 {
        var crc: UInt32 = 0xFFFFFFFF
        for b in data {
            crc ^= UInt32(b)
            for _ in 0..<8 { crc = (crc >> 1) ^ ((crc & 1) != 0 ? 0xEDB88320 : 0) }
        }
        return ~crc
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
