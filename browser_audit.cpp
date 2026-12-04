// browser_audit.cpp this is commited branched
// Windows Browser Profile Forensics Tool (read-only audit)
//
// Discovers Chrome / Edge / Brave / Firefox profiles of the CURRENT Windows user,
// summarises browsing history and saved-login METADATA, and writes browser_audit.txt.
//
// Safety design:
//   * Browser files are never opened for writing. Databases are copied (with shared
//     read access) into a private temp directory and the COPY is queried.
//   * Passwords, usernames, cookies, tokens and encryption keys are never read,
//     queried, decrypted or reported. Saved logins are only counted, plus the site
//     (origin/hostname) they belong to.
//
// Build (MSYS2 UCRT64):
//   g++ -std=c++17 -O2 -Wall -Wextra -o browser_audit.exe browser_audit.cpp -lsqlite3 -lshell32 -lole32 -luuid -ladvapi32

#define NOMINMAX
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <shellapi.h>
#include <shlobj.h>

#include <sqlite3.h>

#include <algorithm>
#include <atomic>
#include <cctype>
#include <cwctype>
#include <ctime>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <optional>
#include <set>
#include <sstream>
#include <string>
#include <vector>

namespace fs = std::filesystem;

static constexpr const char* kVersion = "1.0.0";

// =============================================================================
// 1. Generic helpers: strings, time, Win32 errors
// =============================================================================

static std::string toUtf8(const std::wstring& w) {
    if (w.empty()) return {};
    int n = WideCharToMultiByte(CP_UTF8, 0, w.data(), static_cast<int>(w.size()),
                                nullptr, 0, nullptr, nullptr);
    std::string s(static_cast<size_t>(n), '\0');
    WideCharToMultiByte(CP_UTF8, 0, w.data(), static_cast<int>(w.size()),
                        s.data(), n, nullptr, nullptr);
    return s;
}

static std::wstring fromUtf8(const std::string& s) {
    if (s.empty()) return {};
    int n = MultiByteToWideChar(CP_UTF8, 0, s.data(), static_cast<int>(s.size()), nullptr, 0);
    std::wstring w(static_cast<size_t>(n), L'\0');
    MultiByteToWideChar(CP_UTF8, 0, s.data(), static_cast<int>(s.size()), w.data(), n);
    return w;
}

static std::string pathUtf8(const fs::path& p) { return toUtf8(p.wstring()); }

// Collapse control characters and truncate (without cutting a UTF-8 sequence).
static std::string oneLine(const std::string& in, size_t maxLen = 160) {
    std::string s;
    s.reserve(in.size());
    for (unsigned char c : in) s.push_back((c < 0x20 || c == 0x7f) ? ' ' : static_cast<char>(c));
    if (s.size() > maxLen) {
        size_t cut = maxLen;
        while (cut > 0 && (static_cast<unsigned char>(s[cut]) & 0xC0) == 0x80) --cut;
        s.resize(cut);
        s += "...";
    }
    return s;
}

static std::string padRight(std::string s, size_t width) {
    if (s.size() < width) s.append(width - s.size(), ' ');
    return s;
}

static std::string formatUnix(long long unixSec) {
    if (unixSec < 0 || unixSec > 253402300799LL) return "n/a";
    __time64_t t = unixSec;
    struct tm tmv{};
    if (_gmtime64_s(&tmv, &t) != 0) return "n/a";
    char buf[48];
    std::strftime(buf, sizeof buf, "%Y-%m-%d %H:%M:%S UTC", &tmv);
    return buf;
}

// Both Chromium (since 1601-01-01) and Firefox (since 1970-01-01) store microseconds.
static std::string formatMicros(long long micros, long long epochOffsetSec) {
    if (micros <= 0) return "n/a";
    return formatUnix(micros / 1000000LL - epochOffsetSec);
}

static std::string winError(DWORD code) {
    char* buf = nullptr;
    DWORD n = FormatMessageA(FORMAT_MESSAGE_ALLOCATE_BUFFER | FORMAT_MESSAGE_FROM_SYSTEM |
                                 FORMAT_MESSAGE_IGNORE_INSERTS,
                             nullptr, code, 0, reinterpret_cast<LPSTR>(&buf), 0, nullptr);
    std::string m = (n && buf) ? std::string(buf, n) : "unknown error";
    if (buf) LocalFree(buf);
    while (!m.empty() && (m.back() == '\n' || m.back() == '\r' || m.back() == ' ')) m.pop_back();
    std::string out = m + " (Win32 error " + std::to_string(code) + ")";
    if (code == ERROR_SHARING_VIOLATION || code == ERROR_LOCK_VIOLATION)
        out += " - file is locked; close the browser and re-run";
    else if (code == ERROR_ACCESS_DENIED)
        out += " - access denied; check permissions / security software";
    return out;
}

static std::optional<fs::path> knownFolder(REFKNOWNFOLDERID id) {
    PWSTR raw = nullptr;
    HRESULT hr = SHGetKnownFolderPath(id, 0, nullptr, &raw);
    if (FAILED(hr) || !raw) {
        if (raw) CoTaskMemFree(raw);
        return std::nullopt;
    }
    fs::path p(raw);
    CoTaskMemFree(raw);
    return p;
}

// =============================================================================
// 2. Shared-read file access (never opens anything for writing)
// =============================================================================

static HANDLE openSharedRead(const fs::path& p) {
    return CreateFileW(p.c_str(), GENERIC_READ,
                       FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr,
                       OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL | FILE_FLAG_SEQUENTIAL_SCAN, nullptr);
}

static bool readAll(const fs::path& p, std::string& out, std::string& err,
                    size_t maxBytes = 64u * 1024u * 1024u) {
    HANDLE h = openSharedRead(p);
    if (h == INVALID_HANDLE_VALUE) { err = winError(GetLastError()); return false; }
    LARGE_INTEGER sz{};
    if (!GetFileSizeEx(h, &sz)) { err = winError(GetLastError()); CloseHandle(h); return false; }
    if (static_cast<unsigned long long>(sz.QuadPart) > maxBytes) {
        CloseHandle(h);
        err = "file exceeds the " + std::to_string(maxBytes / (1024 * 1024)) + " MB safety limit";
        return false;
    }
    out.assign(static_cast<size_t>(sz.QuadPart), '\0');
    size_t off = 0;
    while (off < out.size()) {
        DWORD got = 0;
        DWORD chunk = static_cast<DWORD>(std::min<size_t>(out.size() - off, 1u << 20));
        if (!ReadFile(h, &out[off], chunk, &got, nullptr) || got == 0) break;
        off += got;
    }
    out.resize(off);
    CloseHandle(h);
    return true;
}

static bool copyShared(const fs::path& src, const fs::path& dst, std::string& err) {
    HANDLE in = openSharedRead(src);
    if (in == INVALID_HANDLE_VALUE) { err = winError(GetLastError()); return false; }
    HANDLE outH = CreateFileW(dst.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS,
                              FILE_ATTRIBUTE_NORMAL, nullptr);
    if (outH == INVALID_HANDLE_VALUE) {
        err = "cannot create temp copy: " + winError(GetLastError());
        CloseHandle(in);
        return false;
    }
    std::vector<char> buf(1u << 20);
    bool ok = true;
    for (;;) {
        DWORD got = 0;
        if (!ReadFile(in, buf.data(), static_cast<DWORD>(buf.size()), &got, nullptr)) {
            err = winError(GetLastError());
            ok = false;
            break;
        }
        if (got == 0) break;
        DWORD wrote = 0;
        if (!WriteFile(outH, buf.data(), got, &wrote, nullptr) || wrote != got) {
            err = "write to temp copy failed: " + winError(GetLastError());
            ok = false;
            break;
        }
    }
    CloseHandle(in);
    CloseHandle(outH);
    return ok;
}

// =============================================================================
// 3. Temp directory + SQLite snapshot (query a COPY, never the live database)
// =============================================================================

class TempDir {
public:
    TempDir() {
        static std::atomic<unsigned> counter{0};
        wchar_t buf[MAX_PATH + 2];
        DWORD n = GetTempPathW(MAX_PATH, buf);
        fs::path base = n ? fs::path(std::wstring(buf, n)) : fs::path(L".");
        path_ = base / (L"browser_audit_" + std::to_wstring(GetCurrentProcessId()) + L"_" +
                        std::to_wstring(GetTickCount64()) + L"_" + std::to_wstring(counter++));
        std::error_code ec;
        fs::create_directories(path_, ec);
        ok_ = !ec;
    }
    ~TempDir() {
        std::error_code ec;
        fs::remove_all(path_, ec);
    }
    TempDir(const TempDir&) = delete;
    TempDir& operator=(const TempDir&) = delete;
    bool ok() const { return ok_; }
    const fs::path& path() const { return path_; }

private:
    fs::path path_;
    bool ok_ = false;
};

class SqliteSnapshot {
public:
    SqliteSnapshot() = default;
    ~SqliteSnapshot() { close(); }
    SqliteSnapshot(const SqliteSnapshot&) = delete;
    SqliteSnapshot& operator=(const SqliteSnapshot&) = delete;

    // Copies <src> (+ -wal / -journal sidecars) to a temp dir and opens the copy.
    bool open(const fs::path& src, std::string& err, std::vector<std::string>& notes) {
        std::error_code ec;
        if (!fs::exists(src, ec)) { err = "file not found"; return false; }
        if (!tmp_.ok()) { err = "could not create a temporary directory"; return false; }

        fs::path dst = tmp_.path() / L"snapshot.db";
        std::string cerr_;
        if (!copyShared(src, dst, cerr_)) {
            err = "cannot read '" + pathUtf8(src) + "': " + cerr_;
            return false;
        }
        for (const wchar_t* suffix : {L"-wal", L"-journal"}) {
            fs::path s = src;
            s += suffix;
            if (fs::exists(s, ec)) {
                fs::path d = dst;
                d += suffix;
                std::string e2;
                if (!copyShared(s, d, e2))
                    notes.push_back("could not copy sidecar '" + pathUtf8(s.filename()) + "': " + e2 +
                                    " (most recent entries may be missing)");
            }
        }
        // READWRITE here applies only to our private temp COPY (lets SQLite recover
        // a copied WAL/journal). The original file is never opened by SQLite.
        int rc = sqlite3_open_v2(pathUtf8(dst).c_str(), &db_, SQLITE_OPEN_READWRITE, nullptr);
        if (rc != SQLITE_OK) {
            err = std::string("sqlite open failed: ") + (db_ ? sqlite3_errmsg(db_) : sqlite3_errstr(rc));
            close();
            return false;
        }
        sqlite3_busy_timeout(db_, 2000);
        sqlite3_stmt* st = nullptr;  // sanity check: is this really a readable SQLite DB?
        rc = sqlite3_prepare_v2(db_, "SELECT count(*) FROM sqlite_master", -1, &st, nullptr);
        if (rc == SQLITE_OK) rc = sqlite3_step(st);
        sqlite3_finalize(st);
        if (rc != SQLITE_ROW) {
            err = std::string("not a readable SQLite database: ") + sqlite3_errmsg(db_);
            close();
            return false;
        }
        return true;
    }

    sqlite3* get() const { return db_; }

    void close() {
        if (db_) { sqlite3_close(db_); db_ = nullptr; }
    }

private:
    TempDir tmp_;
    sqlite3* db_ = nullptr;
};

template <class RowFn>
static bool runQuery(sqlite3* db, const char* sql, const std::vector<long long>& intParams,
                     RowFn&& onRow, std::string& err) {
    sqlite3_stmt* st = nullptr;
    if (sqlite3_prepare_v2(db, sql, -1, &st, nullptr) != SQLITE_OK) {
        err = sqlite3_errmsg(db);
        return false;
    }
    for (size_t i = 0; i < intParams.size(); ++i)
        sqlite3_bind_int64(st, static_cast<int>(i) + 1, intParams[i]);
    int rc;
    while ((rc = sqlite3_step(st)) == SQLITE_ROW) onRow(st);
    bool ok = (rc == SQLITE_DONE);
    if (!ok) err = sqlite3_errmsg(db);
    sqlite3_finalize(st);
    return ok;
}

static std::string colText(sqlite3_stmt* st, int i) {
    const unsigned char* t = sqlite3_column_text(st, i);
    return t ? std::string(reinterpret_cast<const char*>(t)) : std::string();
}

// =============================================================================
// 4. Minimal JSON string helpers (enough for Local State / logins.json metadata)
// =============================================================================

static void appendUtf8(std::string& o, unsigned cp) {
    if (cp < 0x80) o.push_back(static_cast<char>(cp));
    else if (cp < 0x800) {
        o.push_back(static_cast<char>(0xC0 | (cp >> 6)));
        o.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
    } else if (cp < 0x10000) {
        o.push_back(static_cast<char>(0xE0 | (cp >> 12)));
        o.push_back(static_cast<char>(0x80 | ((cp >> 6) & 0x3F)));
        o.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
    } else {
        o.push_back(static_cast<char>(0xF0 | (cp >> 18)));
        o.push_back(static_cast<char>(0x80 | ((cp >> 12) & 0x3F)));
        o.push_back(static_cast<char>(0x80 | ((cp >> 6) & 0x3F)));
        o.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
    }
}

static bool hex4(const std::string& s, size_t pos, unsigned& v) {
    if (pos + 4 > s.size()) return false;
    v = 0;
    for (size_t i = 0; i < 4; ++i) {
        char c = s[pos + i];
        v <<= 4;
        if (c >= '0' && c <= '9') v |= static_cast<unsigned>(c - '0');
        else if (c >= 'a' && c <= 'f') v |= static_cast<unsigned>(c - 'a' + 10);
        else if (c >= 'A' && c <= 'F') v |= static_cast<unsigned>(c - 'A' + 10);
        else return false;
    }
    return true;
}

// `pos` must index the opening quote of a JSON string.
static bool jsonReadString(const std::string& s, size_t pos, std::string& out, size_t* endPos = nullptr) {
    if (pos >= s.size() || s[pos] != '"') return false;
    out.clear();
    for (size_t i = pos + 1; i < s.size(); ++i) {
        char c = s[i];
        if (c == '"') { if (endPos) *endPos = i + 1; return true; }
        if (c != '\\') { out.push_back(c); continue; }
        if (++i >= s.size()) return false;
        switch (s[i]) {
            case 'n': out.push_back('\n'); break;
            case 't': out.push_back('\t'); break;
            case 'r': out.push_back('\r'); break;
            case 'b': out.push_back('\b'); break;
            case 'f': out.push_back('\f'); break;
            case 'u': {
                unsigned cp = 0;
                if (!hex4(s, i + 1, cp)) return false;
                i += 4;
                if (cp >= 0xD800 && cp <= 0xDBFF && i + 6 < s.size() && s[i + 1] == '\\' && s[i + 2] == 'u') {
                    unsigned lo = 0;
                    if (hex4(s, i + 3, lo) && lo >= 0xDC00 && lo <= 0xDFFF) {
                        cp = 0x10000 + ((cp - 0xD800) << 10) + (lo - 0xDC00);
                        i += 6;
                    }
                }
                appendUtf8(out, cp);
                break;
            }
            default: out.push_back(s[i]); break;  // \" \\ \/
        }
    }
    return false;
}

// Finds every  "key" : "string"  pair and returns the string values.
static std::vector<std::string> jsonStringValues(const std::string& s, const std::string& key,
                                                 size_t maxValues = static_cast<size_t>(-1)) {
    std::vector<std::string> vals;
    const std::string needle = "\"" + key + "\"";
    size_t pos = 0;
    while (vals.size() < maxValues && (pos = s.find(needle, pos)) != std::string::npos) {
        size_t i = pos + needle.size();
        while (i < s.size() && std::isspace(static_cast<unsigned char>(s[i]))) ++i;
        if (i < s.size() && s[i] == ':') {
            ++i;
            while (i < s.size() && std::isspace(static_cast<unsigned char>(s[i]))) ++i;
            std::string v;
            size_t end = i;
            if (i < s.size() && s[i] == '"' && jsonReadString(s, i, v, &end)) {
                vals.push_back(v);
                pos = end;
                continue;
            }
        }
        pos += needle.size();
    }
    return vals;
}

static size_t jsonObjectEnd(const std::string& s, size_t open) {
    int depth = 0;
    bool inStr = false;
    for (size_t i = open; i < s.size(); ++i) {
        char c = s[i];
        if (inStr) {
            if (c == '\\') ++i;
            else if (c == '"') inStr = false;
            continue;
        }
        if (c == '"') inStr = true;
        else if (c == '{') ++depth;
        else if (c == '}' && --depth == 0) return i + 1;
    }
    return std::string::npos;
}

// Chromium "Local State" -> profile.info_cache.<dir>.name
static std::string chromiumProfileName(const std::string& localState, const std::string& dirName) {
    size_t ic = localState.find("\"info_cache\"");
    if (ic == std::string::npos) return {};
    size_t open = localState.find('{', ic);
    if (open == std::string::npos) return {};
    size_t end = jsonObjectEnd(localState, open);
    if (end == std::string::npos) return {};
    std::string cache = localState.substr(open, end - open);

    std::string needle = "\"" + dirName + "\"";
    size_t k = cache.find(needle);
    if (k == std::string::npos) return {};
    size_t eo = cache.find('{', k);
    if (eo == std::string::npos) return {};
    size_t ee = jsonObjectEnd(cache, eo);
    if (ee == std::string::npos) return {};
    auto v = jsonStringValues(cache.substr(eo, ee - eo), "name", 1);
    return v.empty() ? std::string() : v.front();
}

// =============================================================================
// 5. Report writer
// =============================================================================

struct ProfileSummary {
    std::string browser, profile;
    long long historyUrls = -1;   // -1 = unavailable
    long long savedLogins = -1;   // -1 = unavailable
};

class Report {
public:
    explicit Report(std::ostream& o) : o_(o) {}
    void line(const std::string& s = "") { o_ << s << '\n'; }
    void kv(int ind, const std::string& k, const std::string& v) {
        o_ << std::string(static_cast<size_t>(ind), ' ') << padRight(k, 16) << ": " << v << '\n';
    }
    void note(int ind, const std::string& m) {
        o_ << std::string(static_cast<size_t>(ind), ' ') << "[INFO] " << m << '\n';
    }
    void issue(int ind, const char* level, const std::string& ctx, const std::string& m) {
        o_ << std::string(static_cast<size_t>(ind), ' ') << '[' << level << "] " << m << '\n';
        issues_.push_back(std::string(level) + " | " + ctx + " | " + m);
        std::cerr << level << ": " << ctx << ": " << m << '\n';
    }
    void addSummary(ProfileSummary s) { summaries_.push_back(std::move(s)); }
    const std::vector<ProfileSummary>& summaries() const { return summaries_; }
    const std::vector<std::string>& issues() const { return issues_; }

private:
    std::ostream& o_;
    std::vector<ProfileSummary> summaries_;
    std::vector<std::string> issues_;
};

// =============================================================================
// 6. Inspection: history and saved-login metadata
// =============================================================================

struct HistorySpec {
    const char* countSql;
    const char* recentSql;
    long long epochOffsetSec;  // seconds between the browser's epoch and Unix epoch
};

static const HistorySpec kChromiumHistory{
    "SELECT COUNT(*), COALESCE(SUM(visit_count),0), COALESCE(MIN(NULLIF(last_visit_time,0)),0), "
    "COALESCE(MAX(last_visit_time),0) FROM urls",
    "SELECT url, title, visit_count, last_visit_time FROM urls WHERE last_visit_time > 0 "
    "ORDER BY last_visit_time DESC LIMIT ?1",
    11644473600LL  // Chromium: microseconds since 1601-01-01
};

static const HistorySpec kFirefoxHistory{
    "SELECT COUNT(*), COALESCE(SUM(visit_count),0), COALESCE(MIN(last_visit_date),0), "
    "COALESCE(MAX(last_visit_date),0) FROM moz_places "
    "WHERE visit_count > 0 AND last_visit_date IS NOT NULL",
    "SELECT url, title, visit_count, last_visit_date FROM moz_places "
    "WHERE visit_count > 0 AND last_visit_date IS NOT NULL ORDER BY last_visit_date DESC LIMIT ?1",
    0LL  // Firefox: microseconds since 1970-01-01
};

// Returns number of history URL entries, or -1 when unavailable.
static long long inspectHistory(Report& r, int ind, const std::string& ctx, const fs::path& dbPath,
                                const HistorySpec& spec, long long limit) {
    std::error_code ec;
    if (!fs::exists(dbPath, ec)) {
        r.note(ind, "History database '" + pathUtf8(dbPath.filename()) +
                        "' not found (profile unused or history cleared).");
        return -1;
    }
    auto sz = fs::file_size(dbPath, ec);
    r.kv(ind, "History file", pathUtf8(dbPath.filename()) + (ec ? "" : "  (" + std::to_string(sz / 1024) + " KB)"));

    SqliteSnapshot snap;
    std::string err;
    std::vector<std::string> notes;
    if (!snap.open(dbPath, err, notes)) {
        r.issue(ind, "ERROR", ctx, "cannot inspect history: " + err);
        return -1;
    }
    for (const auto& n : notes) r.issue(ind, "WARN", ctx, n);

    long long total = 0, visits = 0, first = 0, last = 0;
    if (!runQuery(snap.get(), spec.countSql, {}, [&](sqlite3_stmt* st) {
            total = sqlite3_column_int64(st, 0);
            visits = sqlite3_column_int64(st, 1);
            first = sqlite3_column_int64(st, 2);
            last = sqlite3_column_int64(st, 3);
        }, err)) {
        r.issue(ind, "ERROR", ctx, "history query failed: " + err + " (unexpected schema / newer browser version?)");
        return -1;
    }
    r.kv(ind, "URL entries", std::to_string(total));
    r.kv(ind, "Total visits", std::to_string(visits));
    r.kv(ind, "Oldest visit", formatMicros(first, spec.epochOffsetSec));
    r.kv(ind, "Newest visit", formatMicros(last, spec.epochOffsetSec));

    if (limit > 0 && total > 0) {
        r.line();
        r.line(std::string(static_cast<size_t>(ind), ' ') + "Most recent entries (up to " + std::to_string(limit) + "):");
        std::string pad(static_cast<size_t>(ind) + 2, ' ');
        if (!runQuery(snap.get(), spec.recentSql, {limit}, [&](sqlite3_stmt* st) {
                std::string when = formatMicros(sqlite3_column_int64(st, 3), spec.epochOffsetSec);
                r.line(pad + "[" + when + "] " + oneLine(colText(st, 0), 200));
                std::string title = oneLine(colText(st, 1), 120);
                r.line(pad + "    " + (title.empty() ? "(no title)" : title) +
                       "  | visits: " + std::to_string(sqlite3_column_int64(st, 2)));
            }, err))
            r.issue(ind, "WARN", ctx, "could not list recent entries: " + err);
    }
    return total;
}

// Chromium: counts logins and lists SITES only. username_value / password_value /
// any encrypted column is never selected.
static long long inspectChromiumLogins(Report& r, int ind, const std::string& ctx,
                                       const fs::path& profileDir, long long limit) {
    long long grand = -1;
    bool any = false;
    for (const wchar_t* fname : {L"Login Data", L"Login Data For Account"}) {
        fs::path p = profileDir / fname;
        std::error_code ec;
        if (!fs::exists(p, ec)) continue;
        any = true;
        std::string label = toUtf8(fname);

        SqliteSnapshot snap;
        std::string err;
        std::vector<std::string> notes;
        if (!snap.open(p, err, notes)) {
            r.issue(ind, "ERROR", ctx, "cannot inspect '" + label + "': " + err);
            continue;
        }
        for (const auto& n : notes) r.issue(ind, "WARN", ctx, n);

        bool useFilter = true;
        long long n = 0;
        auto onCount = [&](sqlite3_stmt* st) { n = sqlite3_column_int64(st, 0); };
        if (!runQuery(snap.get(), "SELECT COUNT(*) FROM logins WHERE blacklisted_by_user = 0", {}, onCount, err)) {
            useFilter = false;
            err.clear();
            if (!runQuery(snap.get(), "SELECT COUNT(*) FROM logins", {}, onCount, err)) {
                r.issue(ind, "ERROR", ctx, "login count query failed on '" + label + "': " + err);
                continue;
            }
        }
        r.kv(ind, "Saved logins", std::to_string(n) + "  (source: " + label + "; count only)");
        grand = (grand < 0 ? 0 : grand) + n;

        if (limit > 0 && n > 0) {
            const char* sql = useFilter
                ? "SELECT origin_url, COUNT(*) FROM logins WHERE blacklisted_by_user = 0 "
                  "GROUP BY origin_url ORDER BY origin_url LIMIT ?1"
                : "SELECT origin_url, COUNT(*) FROM logins GROUP BY origin_url ORDER BY origin_url LIMIT ?1";
            r.line(std::string(static_cast<size_t>(ind), ' ') + "Sites with saved logins (up to " +
                   std::to_string(limit) + "):");
            std::string pad(static_cast<size_t>(ind) + 2, ' ');
            if (!runQuery(snap.get(), sql, {limit}, [&](sqlite3_stmt* st) {
                    r.line(pad + "- " + oneLine(colText(st, 0), 200) + "  (" +
                           std::to_string(sqlite3_column_int64(st, 1)) + " entr" +
                           (sqlite3_column_int64(st, 1) == 1 ? "y" : "ies") + ")");
                }, err))
                r.issue(ind, "WARN", ctx, "could not list login sites: " + err);
        }
    }
    if (!any) r.note(ind, "No saved-login database present in this profile.");
    return grand;
}

// Firefox: logins.json is scanned ONLY for the plaintext "hostname" field.
// encryptedUsername / encryptedPassword / key4.db are never read or parsed.
static long long inspectFirefoxLogins(Report& r, int ind, const std::string& ctx,
                                      const fs::path& profileDir, long long limit) {
    fs::path p = profileDir / L"logins.json";
    std::error_code ec;
    if (!fs::exists(p, ec)) {
        r.note(ind, "No logins.json in this profile (no saved logins).");
        return -1;
    }
    std::string text, err;
    if (!readAll(p, text, err)) {
        r.issue(ind, "ERROR", ctx, "cannot read logins.json: " + err);
        return -1;
    }
    std::vector<std::string> hosts = jsonStringValues(text, "hostname");
    r.kv(ind, "Saved logins", std::to_string(hosts.size()) + "  (source: logins.json; count only)");
    if (limit > 0 && !hosts.empty()) {
        std::sort(hosts.begin(), hosts.end());
        r.line(std::string(static_cast<size_t>(ind), ' ') + "Sites with saved logins (up to " +
               std::to_string(limit) + "):");
        std::string pad(static_cast<size_t>(ind) + 2, ' ');
        long long shown = 0;
        for (const auto& h : hosts) {
            if (shown++ >= limit) break;
            r.line(pad + "- " + oneLine(h, 200));
        }
    }
    return static_cast<long long>(hosts.size());
}

// =============================================================================
// 7. Browser-specific discovery
// =============================================================================

struct Options {
    fs::path output = L"browser_audit.txt";
    long long limit = 25;  // max rows listed per section; 0 = summary only
    bool help = false;
};

static void auditChromium(Report& r, const std::string& browser, const fs::path& root, const Options& opt) {
    r.line();
    r.line("==============================================================");
    r.line(" BROWSER: " + browser);
    r.line("==============================================================");
    r.kv(0, "User data dir", pathUtf8(root));

    std::error_code ec;
    if (!fs::exists(root, ec)) {
        r.note(0, "Not installed / never run for this user (directory does not exist).");
        return;
    }

    std::vector<fs::path> profiles;
    for (fs::directory_iterator it(root, ec), end; !ec && it != end; it.increment(ec)) {
        std::error_code e2;
        if (!it->is_directory(e2)) continue;
        std::string name = pathUtf8(it->path().filename());
        if (name == "System Profile" || name == "Guest Profile") continue;
        if (fs::exists(it->path() / L"Preferences", e2) || fs::exists(it->path() / L"History", e2))
            profiles.push_back(it->path());
    }
    if (ec) r.issue(0, "ERROR", browser, "could not enumerate '" + pathUtf8(root) + "': " + ec.message());
    std::sort(profiles.begin(), profiles.end());
    r.kv(0, "Profiles found", std::to_string(profiles.size()));
    if (profiles.empty()) { r.note(0, "No profile directories detected."); return; }

    std::string localState, err;
    bool haveLocalState = readAll(root / L"Local State", localState, err);
    if (!haveLocalState)
        r.issue(0, "WARN", browser, "cannot read 'Local State' (profile display names unavailable): " + err);

    for (const auto& pdir : profiles) {
        std::string dirName = pathUtf8(pdir.filename());
        std::string ctx = browser + "/" + dirName;
        r.line();
        r.line("  ---- Profile: " + dirName + " ----");
        std::string display = haveLocalState ? chromiumProfileName(localState, dirName) : std::string();
        r.kv(4, "Display name", display.empty() ? "(unknown)" : display);
        r.kv(4, "Path", pathUtf8(pdir));

        ProfileSummary s{browser, dirName + (display.empty() ? "" : " (" + display + ")"), -1, -1};
        s.historyUrls = inspectHistory(r, 4, ctx, pdir / L"History", kChromiumHistory, opt.limit);
        r.line();
        s.savedLogins = inspectChromiumLogins(r, 4, ctx, pdir, opt.limit);
        r.addSummary(std::move(s));
    }
}

struct IniProfile {
    std::string name, path;
    bool relative = true;
};

static std::vector<IniProfile> parseProfilesIni(const std::string& text) {
    std::vector<IniProfile> out;
    std::istringstream in(text);
    std::string ln;
    IniProfile cur;
    bool inProfile = false;
    auto flush = [&]() {
        if (inProfile && !cur.path.empty()) out.push_back(cur);
        cur = IniProfile{};
        inProfile = false;
    };
    auto trim = [](std::string s) {
        while (!s.empty() && std::isspace(static_cast<unsigned char>(s.back()))) s.pop_back();
        size_t i = 0;
        while (i < s.size() && std::isspace(static_cast<unsigned char>(s[i]))) ++i;
        return s.substr(i);
    };
    while (std::getline(in, ln)) {
        ln = trim(ln);
        if (ln.empty() || ln[0] == ';') continue;
        if (ln[0] == '[') {
            flush();
            inProfile = ln.rfind("[Profile", 0) == 0;
            continue;
        }
        if (!inProfile) continue;
        size_t eq = ln.find('=');
        if (eq == std::string::npos) continue;
        std::string k = trim(ln.substr(0, eq)), v = trim(ln.substr(eq + 1));
        if (k == "Name") cur.name = v;
        else if (k == "Path") cur.path = v;
        else if (k == "IsRelative") cur.relative = (v != "0");
    }
    flush();
    return out;
}

static void auditFirefox(Report& r, const fs::path& root, const Options& opt) {
    const std::string browser = "Mozilla Firefox";
    r.line();
    r.line("==============================================================");
    r.line(" BROWSER: " + browser);
    r.line("==============================================================");
    r.kv(0, "Config dir", pathUtf8(root));

    std::error_code ec;
    if (!fs::exists(root, ec)) {
        r.note(0, "Not installed / never run for this user (directory does not exist).");
        return;
    }

    struct Fx { std::string name; fs::path path; };
    std::vector<Fx> profiles;
    std::set<std::wstring> seen;
    auto keyOf = [](const fs::path& p) {
        std::wstring k = p.lexically_normal().wstring();
        std::transform(k.begin(), k.end(), k.begin(), [](wchar_t c) { return static_cast<wchar_t>(std::towlower(c)); });
        return k;
    };
    auto add = [&](const std::string& name, const fs::path& p) {
        if (seen.insert(keyOf(p)).second) profiles.push_back({name, p});
    };

    std::string ini, err;
    if (fs::exists(root / L"profiles.ini", ec)) {
        if (readAll(root / L"profiles.ini", ini, err)) {
            for (const auto& ip : parseProfilesIni(ini)) {
                fs::path p(fromUtf8(ip.path));
                add(ip.name, ip.relative ? root / p : p);
            }
        } else {
            r.issue(0, "WARN", browser, "cannot read profiles.ini: " + err);
        }
    } else {
        r.issue(0, "WARN", browser, "profiles.ini not found; falling back to directory scan.");
    }
    fs::path profilesDir = root / L"Profiles";
    for (fs::directory_iterator it(profilesDir, ec), end; !ec && it != end; it.increment(ec)) {
        std::error_code e2;
        if (it->is_directory(e2) &&
            (fs::exists(it->path() / L"places.sqlite", e2) || fs::exists(it->path() / L"prefs.js", e2)))
            add("(not listed in profiles.ini)", it->path());
    }

    r.kv(0, "Profiles found", std::to_string(profiles.size()));
    if (profiles.empty()) { r.note(0, "No profile directories detected."); return; }

    for (const auto& fx : profiles) {
        std::string dirName = pathUtf8(fx.path.filename());
        std::string ctx = browser + "/" + dirName;
        r.line();
        r.line("  ---- Profile: " + (fx.name.empty() ? dirName : fx.name) + " ----");
        r.kv(4, "Directory", dirName);
        r.kv(4, "Path", pathUtf8(fx.path));
        if (!fs::exists(fx.path, ec)) {
            r.issue(4, "ERROR", ctx, "profile directory listed in profiles.ini does not exist");
            continue;
        }
        ProfileSummary s{browser, fx.name.empty() ? dirName : fx.name, -1, -1};
        s.historyUrls = inspectHistory(r, 4, ctx, fx.path / L"places.sqlite", kFirefoxHistory, opt.limit);
        r.line();
        s.savedLogins = inspectFirefoxLogins(r, 4, ctx, fx.path, opt.limit);
        r.addSummary(std::move(s));
    }
}

// =============================================================================
// 8. CLI + main
// =============================================================================

static bool parseArgs(Options& o, std::string& err) {
    int argc = 0;
    LPWSTR* argv = CommandLineToArgvW(GetCommandLineW(), &argc);
    if (!argv) { err = "cannot parse command line: " + winError(GetLastError()); return false; }
    struct Guard { LPWSTR* p; ~Guard() { LocalFree(p); } } guard{argv};

    for (int i = 1; i < argc; ++i) {
        std::wstring a = argv[i];
        if (a == L"--help" || a == L"-h") {
            o.help = true;
        } else if (a == L"--output" || a == L"-o") {
            if (i + 1 >= argc) { err = "--output requires a file path"; return false; }
            o.output = argv[++i];
        } else if (a == L"--limit" || a == L"-l") {
            if (i + 1 >= argc) { err = "--limit requires a number"; return false; }
            std::wstring v = argv[++i];
            try {
                size_t pos = 0;
                long long n = std::stoll(v, &pos);
                if (pos != v.size() || n < 0 || n > 100000) throw std::out_of_range("range");
                o.limit = n;
            } catch (...) {
                err = "--limit expects an integer between 0 and 100000";
                return false;
            }
        } else {
            err = "unknown option: " + toUtf8(a);
            return false;
        }
    }
    return true;
}

static void printUsage() {
    std::cout <<
        "browser_audit " << kVersion << " - read-only browser profile audit (current user)\n\n"
        "Usage: browser_audit.exe [--output FILE] [--limit N] [--help]\n"
        "  -o, --output FILE   Report path (default: browser_audit.txt)\n"
        "  -l, --limit N       Max history rows / login sites listed per profile (default 25).\n"
        "                      Use 0 for counts and timestamps only.\n"
        "  -h, --help          Show this help\n\n"
        "Passwords, cookies, tokens and keys are never read. Close browsers first for the\n"
        "most complete results (locked or WAL-pending data may otherwise be missing).\n";
}

static std::string currentUser() {
    wchar_t u[257];
    DWORD n = 257;
    return GetUserNameW(u, &n) ? toUtf8(u) : "(unknown)";
}

static std::string currentHost() {
    wchar_t h[MAX_COMPUTERNAME_LENGTH + 1];
    DWORD n = MAX_COMPUTERNAME_LENGTH + 1;
    return GetComputerNameW(h, &n) ? toUtf8(h) : "(unknown)";
}

int main() {
    SetConsoleOutputCP(CP_UTF8);

    Options opt;
    std::string err;
    if (!parseArgs(opt, err)) {
        std::cerr << "error: " << err << "\n\n";
        printUsage();
        return 2;
    }
    if (opt.help) { printUsage(); return 0; }

    if (sqlite3_libversion_number() < 3022000)
        std::cerr << "warning: SQLite " << sqlite3_libversion() << " is old; WAL recovery may be limited.\n";

    std::ofstream out(opt.output, std::ios::binary | std::ios::trunc);
    if (!out) {
        std::cerr << "error: cannot create output file '" << pathUtf8(opt.output)
                  << "'. Check the path and write permissions.\n";
        return 1;
    }

    Report r(out);
    r.line("==============================================================");
    r.line(" BROWSER PROFILE AUDIT REPORT");
    r.line("==============================================================");
    {
        time_t now = time(nullptr);
        r.kv(0, "Generated", formatUnix(static_cast<long long>(now)));
    }
    r.kv(0, "Tool version", kVersion);
    r.kv(0, "Windows user", currentUser());
    r.kv(0, "Computer", currentHost());
    r.kv(0, "SQLite", sqlite3_libversion());
    r.kv(0, "Row limit", std::to_string(opt.limit));
    r.line();
    r.line("Scope & safety");
    r.line("  - Only the current user's profiles are inspected (read-only).");
    r.line("  - Databases are copied to a temp folder and the copy is queried; originals untouched.");
    r.line("  - Passwords, usernames, cookies, tokens and key stores are NEVER read or reported.");
    r.line("  - 'Saved logins' = number of entries and the site they belong to, nothing more.");

    auto localAppData = knownFolder(FOLDERID_LocalAppData);
    auto roamingAppData = knownFolder(FOLDERID_RoamingAppData);

    if (localAppData) {
        std::cout << "Auditing Google Chrome...\n";
        auditChromium(r, "Google Chrome", *localAppData / L"Google" / L"Chrome" / L"User Data", opt);
        std::cout << "Auditing Microsoft Edge...\n";
        auditChromium(r, "Microsoft Edge", *localAppData / L"Microsoft" / L"Edge" / L"User Data", opt);
        std::cout << "Auditing Brave...\n";
        auditChromium(r, "Brave", *localAppData / L"BraveSoftware" / L"Brave-Browser" / L"User Data", opt);
    } else {
        r.issue(0, "ERROR", "environment", "cannot resolve %LOCALAPPDATA%; Chrome/Edge/Brave skipped");
    }
    if (roamingAppData) {
        std::cout << "Auditing Mozilla Firefox...\n";
        auditFirefox(r, *roamingAppData / L"Mozilla" / L"Firefox", opt);
    } else {
        r.issue(0, "ERROR", "environment", "cannot resolve %APPDATA%; Firefox skipped");
    }

    // ---- Summary ----
    r.line();
    r.line("==============================================================");
    r.line(" SUMMARY");
    r.line("==============================================================");
    if (r.summaries().empty()) {
        r.line("  No browser profiles were found.");
    } else {
        r.line("  " + padRight("Browser", 18) + padRight("Profile", 34) + padRight("History URLs", 14) + "Saved logins");
        for (const auto& s : r.summaries()) {
            r.line("  " + padRight(s.browser, 18) + padRight(oneLine(s.profile, 32), 34) +
                   padRight(s.historyUrls < 0 ? "n/a" : std::to_string(s.historyUrls), 14) +
                   (s.savedLogins < 0 ? "n/a" : std::to_string(s.savedLogins)));
        }
    }
    r.line();
    r.line("  Warnings/errors: " + std::to_string(r.issues().size()));
    for (const auto& i : r.issues()) r.line("    * " + i);
    r.line();
    r.line("End of report.");

    out.flush();
    if (!out) {
        std::cerr << "error: failed while writing '" << pathUtf8(opt.output) << "' (disk full?).\n";
        return 1;
    }
    std::cout << "Done. Report written to: " << pathUtf8(fs::absolute(opt.output)) << "\n";
    return 0;
}
