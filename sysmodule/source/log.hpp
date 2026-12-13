#pragma once

#include <switch.h>
#include <cstdarg>

namespace nxproxy {

enum class LogLevel : u32 {
    Off     = 0,
    Info    = 1,
    Verbose = 2,
};

void LogInitialize(LogLevel level);
void LogSetLevel(LogLevel level);
void LogFinalize();

void LogMessage(LogLevel level, const char* tag, const char* fmt, ...) __attribute__((format(printf, 3, 4)));

#define LOG_INFO(tag, fmt, ...)    ::nxproxy::LogMessage(::nxproxy::LogLevel::Info,    tag, fmt, ##__VA_ARGS__)
#define LOG_VERBOSE(tag, fmt, ...) ::nxproxy::LogMessage(::nxproxy::LogLevel::Verbose, tag, fmt, ##__VA_ARGS__)

} // namespace nxproxy
