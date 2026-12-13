#include "log.hpp"

#include <cstdio>
#include <cstring>
#include <sys/stat.h>

namespace nxproxy {

namespace {

constexpr const char* kLogDir  = "sdmc:/config/nx-proxy";
constexpr const char* kLogPath = "sdmc:/config/nx-proxy/nx-proxy.log";
constexpr size_t kMaxLogBytes  = 256 * 1024;

Mutex g_log_mutex;
LogLevel g_log_level = LogLevel::Info;
bool g_log_initialized = false;
u64 g_boot_tick = 0;

void EnsureLogDir() {
    mkdir("sdmc:/config", 0777);
    mkdir(kLogDir, 0777);
}

void RotateIfNeeded() {
    struct stat st{};
    if (stat(kLogPath, &st) == 0 && static_cast<size_t>(st.st_size) >= kMaxLogBytes) {
        FILE* f = std::fopen(kLogPath, "wb");
        if (f) {
            std::fprintf(f, "--- NX-Proxy log rotated ---\n");
            std::fclose(f);
        }
    }
}

} // namespace

void LogInitialize(LogLevel level) {
    mutexInit(&g_log_mutex);
    mutexLock(&g_log_mutex);
    g_log_level = level;
    g_boot_tick = armGetSystemTick();
    g_log_initialized = true;
    EnsureLogDir();
    mutexUnlock(&g_log_mutex);
}

void LogSetLevel(LogLevel level) {
    if (!g_log_initialized) return;
    mutexLock(&g_log_mutex);
    g_log_level = level;
    mutexUnlock(&g_log_mutex);
}

void LogFinalize() {
    if (!g_log_initialized) return;
    mutexLock(&g_log_mutex);
    g_log_initialized = false;
    mutexUnlock(&g_log_mutex);
}

void LogMessage(LogLevel level, const char* tag, const char* fmt, ...) {
    if (!g_log_initialized) return;
    if (static_cast<u32>(level) == 0 || static_cast<u32>(level) > static_cast<u32>(g_log_level)) {
        return;
    }

    char msg_buf[512];
    va_list args;
    va_start(args, fmt);
    std::vsnprintf(msg_buf, sizeof(msg_buf), fmt, args);
    va_end(args);

    u64 elapsed_ms = armTicksToNs(armGetSystemTick() - g_boot_tick) / 1000000ULL;

    mutexLock(&g_log_mutex);
    RotateIfNeeded();
    FILE* f = std::fopen(kLogPath, "ab");
    if (f) {
        std::fprintf(f, "[%llu.%03llu][%s] %s\n",
                     static_cast<unsigned long long>(elapsed_ms / 1000ULL),
                     static_cast<unsigned long long>(elapsed_ms % 1000ULL),
                     tag ? tag : "NX",
                     msg_buf);
        std::fclose(f);
    }
    mutexUnlock(&g_log_mutex);
}

} // namespace nxproxy
