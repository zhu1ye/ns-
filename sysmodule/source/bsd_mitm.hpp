#pragma once

#include "config.hpp"
#include "sm_mitm.hpp"
#include <switch.h>

namespace nxproxy {

// Starts the bsd:u Atmosphère MITM server (query listener + session accept thread + worker pool).
// Non-blocking after spawning internal threads; returns false if bsd:u MITM could not be installed
// (e.g. conflict with another sysmodule already hooking bsd:u).
bool StartBsdMitmServer();

// Gracefully stops accepting new sessions and uninstalls bsd:u MITM.
void StopBsdMitmServer();

} // namespace nxproxy
