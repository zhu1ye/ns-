#pragma once

#include "config.hpp"
#include <switch.h>

namespace nxproxy {

constexpr const char* kControlServiceName = "nxproxy";

enum ControlCmd : u32 {
    ControlCmd_GetStatus         = 0,
    ControlCmd_SetEnabled        = 1,
    ControlCmd_SetActiveProfile  = 2,
    ControlCmd_SetUdpEnabled     = 3,
    ControlCmd_ReloadConfig      = 4,
    ControlCmd_GetProfileSummary = 5,
    ControlCmd_TestProxyLatency  = 6,
};

bool StartControlService();
void StopControlService();

} // namespace nxproxy
