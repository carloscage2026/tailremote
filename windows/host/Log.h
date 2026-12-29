#pragma once

#include <string>
#include <string_view>

namespace tv::log {

// Initializes the rotating runtime log file.
// By default writes to <exeDir>\tailremote.log and falls back to
// %LOCALAPPDATA%\TailRemote\tailremote.log when <exeDir> is not writable.
// Logging is a no-op until init() is called (so unit tests stay quiet unless opting in).
void init(std::string_view role, const std::wstring& pathOverride = {});
void shutdown();

std::wstring path();
bool isInitialized();

void write(const char* level, const char* tag, std::string_view message);

inline void info(const char* tag, std::string_view message) { write("INFO", tag, message); }
inline void warn(const char* tag, std::string_view message) { write("WARN", tag, message); }
inline void error(const char* tag, std::string_view message) { write("ERROR", tag, message); }

} // namespace tv::log
