#ifndef SYSTEM_H_INCLUDED
#define SYSTEM_H_INCLUDED

#include <ctime>
#include <string>

void sleepMs(int interval);
std::string getEnv(const std::string &name);
std::string getSystemProxy();

inline bool safeLocaltime(std::time_t timestamp, std::tm &out)
{
#ifdef _WIN32
    return localtime_s(&out, &timestamp) == 0;
#else
    return localtime_r(&timestamp, &out) != nullptr;
#endif
}

#endif // SYSTEM_H_INCLUDED
