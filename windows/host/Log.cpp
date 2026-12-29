#include "Log.h"
#include "WinFs.h"
#include <windows.h>
#include <shlobj.h>
#include <algorithm>
#include <cstdio>
#include <mutex>

namespace tv::log {
namespace {

constexpr uint64_t kMaxLogBytes = 4ull * 1024ull * 1024ull;
constexpr size_t kMaxMessageBytes = 4096u;
constexpr DWORD kRotateMutexWaitMs = 250u;
constexpr wchar_t kLogFileName[] = L"tailremote.log";

std::mutex gLogMu;
bool gInitialized = false;
std::string gRole = "app";
std::wstring gLogPath;
bool gUsedFallback = false;

std::wstring exeDirPath() {
    std::wstring buf(MAX_PATH, L'\0');
    for (;;) {
        DWORD n = GetModuleFileNameW(nullptr, buf.data(), static_cast<DWORD>(buf.size()));
        if (n == 0) return {};
        if (n < buf.size() - 1) {
            buf.resize(n);
            return fs::parentPath(buf);
        }
        if (buf.size() >= 32768) return {};
        buf.resize(buf.size() * 2);
    }
}

std::wstring fallbackLogPath() {
    PWSTR localApp = nullptr;
    if (FAILED(SHGetKnownFolderPath(FOLDERID_LocalAppData, 0, nullptr, &localApp)) || !localApp) {
        return {};
    }
    std::wstring dir = fs::join(localApp, L"TailRemote");
    CoTaskMemFree(localApp);
    if (!fs::createDirectories(dir)) return {};
    return fs::join(dir, kLogFileName);
}

bool isSafeLogTarget(const std::wstring& path) {
    if (path.empty()) return false;
    const DWORD attrs = GetFileAttributesW(path.c_str());
    if (attrs == INVALID_FILE_ATTRIBUTES) return true;
    return (attrs & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT)) == 0;
}

HANDLE openAppendHandle(const std::wstring& path) {
    if (!isSafeLogTarget(path)) return INVALID_HANDLE_VALUE;
    const std::wstring parent = fs::parentPath(path);
    if (!parent.empty() && !fs::exists(parent)) {
        if (!fs::createDirectories(parent)) return INVALID_HANDLE_VALUE;
    }
    if (!parent.empty() && fs::isReparsePoint(parent)) return INVALID_HANDLE_VALUE;
    HANDLE h = CreateFileW(
        path.c_str(),
        FILE_APPEND_DATA | FILE_READ_ATTRIBUTES,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        nullptr,
        OPEN_ALWAYS,
        FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT,
        nullptr);
    if (h == INVALID_HANDLE_VALUE) return INVALID_HANDLE_VALUE;
    BY_HANDLE_FILE_INFORMATION info{};
    if (!GetFileInformationByHandle(h, &info) ||
        (info.dwFileAttributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT)) != 0) {
        CloseHandle(h);
        return INVALID_HANDLE_VALUE;
    }
    return h;
}

HANDLE acquireRotateMutex(bool& lockedOut) {
    lockedOut = false;
    HANDLE m = CreateMutexW(nullptr, FALSE, L"Global\\TailRemote.LogRotate");
    if (!m && GetLastError() == ERROR_ACCESS_DENIED) {
        m = CreateMutexW(nullptr, FALSE, L"Local\\TailRemote.LogRotate");
    }
    if (!m) return nullptr;
    DWORD w = WaitForSingleObject(m, kRotateMutexWaitMs);
    if (w == WAIT_OBJECT_0 || w == WAIT_ABANDONED) {
        lockedOut = true;
    }
    return m;
}

void maybeRotateLocked(const std::wstring& path) {
    uint64_t sz = 0;
    if (!fs::fileSize(path, sz) || sz < kMaxLogBytes) return;
    bool locked = false;
    HANDLE m = acquireRotateMutex(locked);
    if (locked) {
        uint64_t curSz = 0;
        if (fs::fileSize(path, curSz) && curSz >= kMaxLogBytes && isSafeLogTarget(path)) {
            std::wstring backup = path + L".1";
            if (isSafeLogTarget(backup)) {
                MoveFileExW(path.c_str(), backup.c_str(), MOVEFILE_REPLACE_EXISTING);
            }
        }
        ReleaseMutex(m);
    }
    if (m) CloseHandle(m);
}

std::string sanitizeMessage(std::string_view msg) {
    const size_t n = std::min(msg.size(), kMaxMessageBytes);
    std::string out;
    out.reserve(n + (msg.size() > kMaxMessageBytes ? 3 : 0));
    for (size_t i = 0; i < n; ++i) {
        char c = msg[i];
        if (c == '\r' || c == '\n' || c == '\0') out.push_back(' ');
        else out.push_back(c);
    }
    if (msg.size() > kMaxMessageBytes) out.append("...");
    return out;
}

std::string formatLine(const std::string& role, const char* level, const char* tag, std::string_view message) {
    SYSTEMTIME st{};
    GetLocalTime(&st);
    char hdr[160]{};
    int hdrLen = std::snprintf(
        hdr, sizeof(hdr),
        "[%04u-%02u-%02u %02u:%02u:%02u.%03u] [pid=%lu] [tid=%lu] [%s] [%s] [%s] ",
        unsigned(st.wYear), unsigned(st.wMonth), unsigned(st.wDay),
        unsigned(st.wHour), unsigned(st.wMinute), unsigned(st.wSecond),
        unsigned(st.wMilliseconds),
        static_cast<unsigned long>(GetCurrentProcessId()),
        static_cast<unsigned long>(GetCurrentThreadId()),
        role.c_str(),
        (level && level[0]) ? level : "INFO",
        (tag && tag[0]) ? tag : "app");
    std::string line;
    if (hdrLen > 0) line.append(hdr, static_cast<size_t>(std::min<int>(hdrLen, static_cast<int>(sizeof(hdr) - 1))));
    line.append(sanitizeMessage(message));
    line.append("\r\n");
    return line;
}

void appendLineLocked(const std::wstring& path, const std::string& line) {
    if (path.empty()) return;
    maybeRotateLocked(path);
    HANDLE h = openAppendHandle(path);
    if (h == INVALID_HANDLE_VALUE) return;
    size_t off = 0;
    while (off < line.size()) {
        DWORD written = 0;
        DWORD want = static_cast<DWORD>(std::min<size_t>(line.size() - off, 65536u));
        if (!WriteFile(h, line.data() + off, want, &written, nullptr) || written == 0) break;
        off += written;
    }
    CloseHandle(h);
}

} // namespace

void init(std::string_view role, const std::wstring& pathOverride) {
    std::wstring chosen;
    bool usedFallback = false;
    {
        std::lock_guard lock(gLogMu);
        gRole = role.empty() ? "app" : std::string(role);
        gLogPath.clear();
        gUsedFallback = false;
        gInitialized = true;

        if (!pathOverride.empty()) {
            HANDLE h = openAppendHandle(pathOverride);
            if (h != INVALID_HANDLE_VALUE) {
                CloseHandle(h);
                gLogPath = pathOverride;
            }
        } else {
            const std::wstring dir = exeDirPath();
            if (!dir.empty()) {
                std::wstring primary = fs::join(dir, kLogFileName);
                HANDLE h = openAppendHandle(primary);
                if (h != INVALID_HANDLE_VALUE) {
                    CloseHandle(h);
                    gLogPath = std::move(primary);
                }
            }
            if (gLogPath.empty()) {
                std::wstring fb = fallbackLogPath();
                if (!fb.empty()) {
                    HANDLE h = openAppendHandle(fb);
                    if (h != INVALID_HANDLE_VALUE) {
                        CloseHandle(h);
                        gLogPath = std::move(fb);
                        gUsedFallback = true;
                    }
                }
            }
        }
        chosen = gLogPath;
        usedFallback = gUsedFallback;
    }

    if (!chosen.empty()) {
        std::string utf8Path;
        int need = WideCharToMultiByte(CP_UTF8, 0, chosen.data(), static_cast<int>(chosen.size()),
                                       nullptr, 0, nullptr, nullptr);
        if (need > 0) {
            utf8Path.resize(static_cast<size_t>(need));
            WideCharToMultiByte(CP_UTF8, 0, chosen.data(), static_cast<int>(chosen.size()),
                                utf8Path.data(), need, nullptr, nullptr);
        }
        info("log", usedFallback
                        ? ("runtime log initialized (exe dir unwritable, fallback): " + utf8Path)
                        : ("runtime log initialized: " + utf8Path));
    } else {
        OutputDebugStringA("TailRemote: could not open runtime log file; continuing with OutputDebugString only.\n");
    }
}

void shutdown() {
    std::lock_guard lock(gLogMu);
    gInitialized = false;
    gLogPath.clear();
    gUsedFallback = false;
}

std::wstring path() {
    std::lock_guard lock(gLogMu);
    return gLogPath;
}

bool isInitialized() {
    std::lock_guard lock(gLogMu);
    return gInitialized;
}

void write(const char* level, const char* tag, std::string_view message) {
    std::string line;
    std::wstring target;
    {
        std::lock_guard lock(gLogMu);
        if (!gInitialized) return;
        line = formatLine(gRole, level, tag, message);
        target = gLogPath;
        if (!target.empty()) {
            appendLineLocked(target, line);
        }
    }
    if (!line.empty()) {
        OutputDebugStringA(line.c_str());
    }
}

} // namespace tv::log
