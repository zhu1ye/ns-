#pragma once

#include <switch.h>
#include <cstdint>

namespace nxproxy {

// Exact 0x20-byte Atmosphère sm::MitmProcessInfo layout
struct MitmProcessInfo {
    u64 process_id;
    u64 program_id;
    u64 keys_held;
    u64 override_flags;
};
static_assert(sizeof(MitmProcessInfo) == 0x20, "MitmProcessInfo must be 0x20 bytes");

// Atmosphère sm: MitM extensions (auto-selects TIPC on HOS 12+ and CMIF on HOS <12)
Result SmInstallMitm(const char* service_name, Handle& out_server_port, Handle& out_query_session);
Result SmUninstallMitm(const char* service_name);
Result SmAcknowledgeMitmSession(const char* service_name, MitmProcessInfo& out_client_info, Handle& out_forward_handle);

// Handles a single Atmosphère MitM Query IPC request on qry_h (supports both CMIF and TIPC)
// Calls should_mitm_cb(client_info) for Cmd 65000 (ShouldMitm) and acknowledges Cmd 65001 (AssociatePidToMitm).
Result HandleMitmQueryRequest(Handle query_session, bool (*should_mitm_cb)(const MitmProcessInfo&));

} // namespace nxproxy
