#include "sm_mitm.hpp"
#include "log.hpp"

#include <cstring>

namespace nxproxy {

namespace {

constexpr u32 kSmCmdAtmosphereInstallMitm            = 65000;
constexpr u32 kSmCmdAtmosphereUninstallMitm          = 65001;
constexpr u32 kSmCmdAtmosphereAcknowledgeMitmSession = 65003;

constexpr u32 kQueryCmdShouldMitm        = 65000;
constexpr u32 kQueryCmdAssociatePidToMitm = 65001;

constexpr u32 kCmifInMagic  = 0x49434653u; // "SFCI"
constexpr u32 kCmifOutMagic = 0x4F434653u; // "SFCO"

} // namespace

Result SmInstallMitm(const char* service_name, Handle& out_server_port, Handle& out_query_session) {
    out_server_port = INVALID_HANDLE;
    out_query_session = INVALID_HANDLE;

    SmServiceName name = smEncodeName(service_name);
    Handle handles[2] = { INVALID_HANDLE, INVALID_HANDLE };
    Result rc = 0;

    if (hosversionAtLeast(12, 0, 0)) {
        rc = tipcDispatchIn(smGetServiceSessionTipc(), kSmCmdAtmosphereInstallMitm, name,
            .out_handle_attrs = { SfOutHandleAttr_HipcMove, SfOutHandleAttr_HipcMove },
            .out_handles = handles
        );
    } else {
        rc = serviceDispatchIn(smGetServiceSession(), kSmCmdAtmosphereInstallMitm, name,
            .out_handle_attrs = { SfOutHandleAttr_HipcMove, SfOutHandleAttr_HipcMove },
            .out_handles = handles
        );
    }

    if (R_SUCCEEDED(rc)) {
        out_server_port   = handles[0];
        out_query_session = handles[1];
    }
    return rc;
}

Result SmUninstallMitm(const char* service_name) {
    SmServiceName name = smEncodeName(service_name);
    if (hosversionAtLeast(12, 0, 0)) {
        return tipcDispatchIn(smGetServiceSessionTipc(), kSmCmdAtmosphereUninstallMitm, name);
    }
    return serviceDispatchIn(smGetServiceSession(), kSmCmdAtmosphereUninstallMitm, name);
}

Result SmAcknowledgeMitmSession(const char* service_name, MitmProcessInfo& out_client_info, Handle& out_forward_handle) {
    out_client_info = MitmProcessInfo{};
    out_forward_handle = INVALID_HANDLE;

    SmServiceName name = smEncodeName(service_name);
    Result rc = 0;

    if (hosversionAtLeast(12, 0, 0)) {
        rc = tipcDispatchInOut(smGetServiceSessionTipc(), kSmCmdAtmosphereAcknowledgeMitmSession,
                               name, out_client_info,
            .out_handle_attrs = { SfOutHandleAttr_HipcMove },
            .out_handles = &out_forward_handle
        );
    } else {
        rc = serviceDispatchInOut(smGetServiceSession(), kSmCmdAtmosphereAcknowledgeMitmSession,
                                  name, out_client_info,
            .out_handle_attrs = { SfOutHandleAttr_HipcMove },
            .out_handles = &out_forward_handle
        );
    }
    return rc;
}

Result HandleMitmQueryRequest(Handle query_session, bool (*should_mitm_cb)(const MitmProcessInfo&)) {
    u8* tls = static_cast<u8*>(armGetTls());
    u32 w0 = 0;
    std::memcpy(&w0, tls, sizeof(w0));
    u16 type = static_cast<u16>(w0 & 0xFFFFu);

    // Handle Close (type == 2)
    if (type == CmifCommandType_Close) {
        return MAKERESULT(Module_Libnx, LibnxError_NotFound);
    }

    HipcParsedRequest parsed = hipcParseRequest(tls);

    // Detect TIPC (type >= 16) vs CMIF (type == 4 / 6)
    bool is_tipc = (type >= 16);
    u32 cmd_id = 0;
    const u8* payload = nullptr;
    size_t payload_size = 0;

    if (is_tipc) {
        cmd_id = static_cast<u32>(type - 16);
        payload = reinterpret_cast<const u8*>(parsed.data.data_words);
        payload_size = parsed.meta.num_data_words * sizeof(u32);
    } else if (type == CmifCommandType_Request || type == CmifCommandType_RequestWithContext) {
        // Align data_words up to 16-byte boundary relative to TLS start
        uintptr_t data_ptr = reinterpret_cast<uintptr_t>(parsed.data.data_words);
        uintptr_t aligned = (data_ptr + 15u) & ~static_cast<uintptr_t>(15u);
        size_t pad = aligned - data_ptr;
        size_t total = parsed.meta.num_data_words * sizeof(u32);
        if (total < pad + sizeof(CmifInHeader)) {
            return MAKERESULT(Module_Libnx, LibnxError_BadInput);
        }
        const auto* hdr = reinterpret_cast<const CmifInHeader*>(aligned);
        if (hdr->magic != kCmifInMagic) {
            return MAKERESULT(Module_Libnx, LibnxError_BadInput);
        }
        cmd_id = hdr->command_id;
        payload = reinterpret_cast<const u8*>(aligned + sizeof(CmifInHeader));
        payload_size = total - pad - sizeof(CmifInHeader);
    } else if (type == CmifCommandType_Control || type == CmifCommandType_ControlWithContext) {
        // Reply pointer_buffer_size = 0 for query channel control commands
        std::memset(tls, 0, 0x100);
        HipcRequest out_req = hipcMakeRequestInline(tls,
            .type = CmifCommandType_Invalid,
            .num_data_words = 10
        );
        uintptr_t base = reinterpret_cast<uintptr_t>(tls);
        uintptr_t dptr = reinterpret_cast<uintptr_t>(out_req.data_words);
        uintptr_t aligned = (dptr + 15u) & ~static_cast<uintptr_t>(15u);
        auto* ohdr = reinterpret_cast<CmifOutHeader*>(aligned);
        ohdr->magic = kCmifOutMagic;
        ohdr->version = 0;
        ohdr->result = 0;
        ohdr->token = 0;
        u16 ptr_sz = 0;
        std::memcpy(reinterpret_cast<u8*>(aligned + sizeof(CmifOutHeader)), &ptr_sz, sizeof(ptr_sz));
        (void)base;
        s32 dummy = 0;
        Result r = svcReplyAndReceive(&dummy, &query_session, 0, query_session, 0);
        return (r == KERNELRESULT(TimedOut)) ? 0 : r;
    } else {
        return MAKERESULT(Module_Libnx, LibnxError_BadInput);
    }

    Result cmd_res = 0;
    u8 out_raw[8] = {};
    size_t out_raw_size = 0;

    if (cmd_id == kQueryCmdShouldMitm || (is_tipc && cmd_id == 0)) {
        bool do_mitm = false;
        if (payload_size >= sizeof(MitmProcessInfo) && should_mitm_cb) {
            MitmProcessInfo info{};
            std::memcpy(&info, payload, sizeof(info));
            do_mitm = should_mitm_cb(info);
            if (do_mitm) {
                LOG_INFO("QRY", "ShouldMitm pid=%llu tid=%016llX -> YES",
                         static_cast<unsigned long long>(info.process_id),
                         static_cast<unsigned long long>(info.program_id));
            } else {
                LOG_VERBOSE("QRY", "ShouldMitm pid=%llu tid=%016llX -> NO",
                            static_cast<unsigned long long>(info.process_id),
                            static_cast<unsigned long long>(info.program_id));
            }
        }
        out_raw[0] = do_mitm ? 1 : 0;
        out_raw_size = 1;
    } else if (cmd_id == kQueryCmdAssociatePidToMitm || (is_tipc && cmd_id == 1)) {
        // Acknowledge AssociatePidToMitm cleanly
        cmd_res = 0;
        out_raw_size = 0;
    } else {
        LOG_INFO("QRY", "Unknown query cmd type=%u cmd_id=%u is_tipc=%d", type, cmd_id, is_tipc ? 1 : 0);
        cmd_res = MAKERESULT(Module_Libnx, LibnxError_NotFound);
    }

    // Build reply in matching wire format (TIPC vs CMIF)
    std::memset(tls, 0, 0x100);
    if (is_tipc) {
        u32 data_words = static_cast<u32>((sizeof(Result) + out_raw_size + 3) / 4);
        HipcRequest out_req = hipcMakeRequestInline(tls,
            .type = type,
            .num_data_words = data_words
        );
        u8* dst = reinterpret_cast<u8*>(out_req.data_words);
        std::memcpy(dst, &cmd_res, sizeof(Result));
        if (out_raw_size > 0) {
            std::memcpy(dst + sizeof(Result), out_raw, out_raw_size);
        }
    } else {
        u32 payload_words = static_cast<u32>((out_raw_size + 3) / 4);
        // 4 words padding + 4 words CmifOutHeader + payload_words
        HipcRequest out_req = hipcMakeRequestInline(tls,
            .type = CmifCommandType_Invalid,
            .num_data_words = 4 + 4 + payload_words
        );
        uintptr_t dptr = reinterpret_cast<uintptr_t>(out_req.data_words);
        uintptr_t aligned = (dptr + 15u) & ~static_cast<uintptr_t>(15u);
        auto* ohdr = reinterpret_cast<CmifOutHeader*>(aligned);
        ohdr->magic   = kCmifOutMagic;
        ohdr->version = 0;
        ohdr->result  = cmd_res;
        ohdr->token   = 0;
        if (out_raw_size > 0) {
            std::memcpy(reinterpret_cast<u8*>(aligned + sizeof(CmifOutHeader)), out_raw, out_raw_size);
        }
    }

    s32 dummy = 0;
    Result r = svcReplyAndReceive(&dummy, &query_session, 0, query_session, 0);
    return (r == KERNELRESULT(TimedOut)) ? 0 : r;
}

} // namespace nxproxy
