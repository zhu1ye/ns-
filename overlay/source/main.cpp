#define TESLA_INIT_IMPL
#include <tesla.hpp>

#include "config.hpp"
#include "control_service.hpp"

#include <cstdio>
#include <cstring>

namespace {

class NxProxyClient {
public:
    bool Connect() {
        if (m_connected) return true;
        Result rc = smGetService(&m_srv, nxproxy::kControlServiceName);
        m_connected = R_SUCCEEDED(rc);
        return m_connected;
    }

    void Disconnect() {
        if (m_connected) {
            serviceClose(&m_srv);
            m_connected = false;
        }
    }

    bool IsConnected() const { return m_connected; }

    bool GetStatus(nxproxy::ControlStatus& out, Result* out_rc = nullptr) {
        if (!m_connected) return false;
        std::memset(&out, 0, sizeof(out));
        Result rc = serviceDispatchOut(&m_srv, nxproxy::ControlCmd_GetStatus, out);
        if (out_rc) *out_rc = rc;
        return R_SUCCEEDED(rc);
    }

    bool SetEnabled(bool enabled) {
        if (!m_connected) return false;
        u32 in = enabled ? 1u : 0u;
        u32 out = 0;
        Result rc = serviceDispatchInOut(&m_srv, nxproxy::ControlCmd_SetEnabled, in, out);
        return R_SUCCEEDED(rc) && out != 0;
    }

    bool SetActiveProfile(u32 idx) {
        if (!m_connected) return false;
        u32 out = 0;
        Result rc = serviceDispatchInOut(&m_srv, nxproxy::ControlCmd_SetActiveProfile, idx, out);
        return R_SUCCEEDED(rc) && out != 0;
    }

    bool SetUdpEnabled(bool enabled) {
        if (!m_connected) return false;
        u32 in = enabled ? 1u : 0u;
        u32 out = 0;
        Result rc = serviceDispatchInOut(&m_srv, nxproxy::ControlCmd_SetUdpEnabled, in, out);
        return R_SUCCEEDED(rc) && out != 0;
    }

    bool ReloadConfig() {
        if (!m_connected) return false;
        u32 out = 0;
        Result rc = serviceDispatchOut(&m_srv, nxproxy::ControlCmd_ReloadConfig, out);
        return R_SUCCEEDED(rc) && out != 0;
    }

    bool GetProfileSummary(u32 idx, nxproxy::ControlProfileSummary& out) {
        if (!m_connected) return false;
        std::memset(&out, 0, sizeof(out));
        Result rc = serviceDispatchInOut(&m_srv, nxproxy::ControlCmd_GetProfileSummary, idx, out);
        return R_SUCCEEDED(rc) && out.ok != 0;
    }

    s32 TestLatencyMs() {
        if (!m_connected) return -1;
        s32 rtt = -1;
        Result rc = serviceDispatchOut(&m_srv, nxproxy::ControlCmd_TestProxyLatency, rtt);
        return R_SUCCEEDED(rc) ? rtt : -1;
    }

private:
    Service m_srv{};
    bool m_connected = false;
};

NxProxyClient g_client;

const char* MitmStateToString(u32 state) {
    switch (static_cast<nxproxy::MitmState>(state)) {
        case nxproxy::MitmState::Active:            return "Active (bsd:u MITM)";
        case nxproxy::MitmState::ConflictBsdHooked: return "CONFLICT: bsd:u hooked!";
        case nxproxy::MitmState::InstallFailed:     return "MITM Install Failed";
        default:                                    return "Starting...";
    }
}

class MainGui : public tsl::Gui {
public:
    MainGui() = default;

    tsl::elm::Element* createUI() override {
        auto* frame = new tsl::elm::OverlayFrame("NX-Proxy", "Nextendo TCP+UDP / Full-Cone");
        auto* list  = new tsl::elm::List();

        if (!g_client.Connect()) {
            list->addItem(new tsl::elm::CategoryHeader("Sysmodule Status"));
            list->addItem(new tsl::elm::ListItem("nx-proxy not running!"));
            list->addItem(new tsl::elm::ListItem("Check boot2.flag & reboot"));
            frame->setContent(list);
            return frame;
        }

        nxproxy::ControlStatus st{};
        Result status_rc = 0;
        bool got_status = g_client.GetStatus(st, &status_rc);

        // Status & Live Stats Header
        list->addItem(new tsl::elm::CategoryHeader("Status & Telemetry"));

        m_status_item = new tsl::elm::ListItem("MITM State");
        if (got_status) {
            m_status_item->setValue(MitmStateToString(st.mitm_state));
        } else {
            char err_buf[32];
            std::snprintf(err_buf, sizeof(err_buf), "IPC err 0x%x", status_rc);
            m_status_item->setValue(err_buf);
        }
        list->addItem(m_status_item);

        m_stats_item = new tsl::elm::ListItem("UDP TX/RX");
        {
            char buf[48];
            std::snprintf(buf, sizeof(buf), "%llu / %llu pkts",
                          static_cast<unsigned long long>(st.udp_tx_packets),
                          static_cast<unsigned long long>(st.udp_rx_packets));
            m_stats_item->setValue(buf);
        }
        list->addItem(m_stats_item);

        m_sessions_item = new tsl::elm::ListItem("TCP / UDP-NAT");
        {
            char buf[48];
            std::snprintf(buf, sizeof(buf), "%llu / %llu (err:%llu)",
                          static_cast<unsigned long long>(st.tcp_connections),
                          static_cast<unsigned long long>(st.udp_sessions_active),
                          static_cast<unsigned long long>(st.errors));
            m_sessions_item->setValue(buf);
        }
        list->addItem(m_sessions_item);

        // Quick Controls
        list->addItem(new tsl::elm::CategoryHeader("Controls"));

        auto* enable_toggle = new tsl::elm::ToggleListItem("Enable Proxy", st.enabled != 0);
        enable_toggle->setStateChangedListener([](bool state) {
            g_client.SetEnabled(state);
        });
        m_enable_toggle = enable_toggle;
        list->addItem(enable_toggle);

        auto* udp_toggle = new tsl::elm::ToggleListItem("UDP Relay (Full-Cone)", st.udp_enabled != 0);
        udp_toggle->setStateChangedListener([](bool state) {
            g_client.SetUdpEnabled(state);
        });
        m_udp_toggle = udp_toggle;
        list->addItem(udp_toggle);

        m_ping_item = new tsl::elm::ListItem("Test Active Proxy Ping");
        m_ping_item->setValue("Press A");
        m_ping_item->setClickListener([this](u64 keys) {
            if (keys & HidNpadButton_A) {
                s32 ms = g_client.TestLatencyMs();
                char buf[32];
                if (ms > 0) {
                    std::snprintf(buf, sizeof(buf), "%d ms (OK)", ms);
                } else {
                    std::snprintf(buf, sizeof(buf), "Fail (%d)", ms);
                }
                m_ping_item->setValue(buf);
                return true;
            }
            return false;
        });
        list->addItem(m_ping_item);

        auto* reload_item = new tsl::elm::ListItem("Reload config.ini");
        reload_item->setClickListener([this](u64 keys) {
            if (keys & HidNpadButton_A) {
                bool ok = g_client.ReloadConfig();
                if (m_reload_item) {
                    m_reload_item->setValue(ok ? "Reloaded!" : "Load failed");
                }
                RefreshProfileMarkers();
                return true;
            }
            return false;
        });
        m_reload_item = reload_item;
        list->addItem(reload_item);

        // Node Profiles
        list->addItem(new tsl::elm::CategoryHeader("Proxy Nodes"));
        m_profile_count = 0;
        for (u32 i = 0; i < st.profile_count && i < nxproxy::kMaxProfiles; ++i) {
            nxproxy::ControlProfileSummary sum{};
            if (!g_client.GetProfileSummary(i, sum)) continue;

            m_profiles[m_profile_count] = sum;
            char label[64];
            std::snprintf(label, sizeof(label), "[%s] %s",
                          sum.protocol == 0 ? "S5" : "SS", sum.name);
            char val[80];
            std::snprintf(val, sizeof(val), "%s:%u%s",
                          sum.host, sum.port,
                          (i == st.active_profile_index) ? " *" : "");

            auto* item = new tsl::elm::ListItem(label);
            item->setValue(val);
            u32 slot_idx = m_profile_count;
            item->setClickListener([this, i, slot_idx](u64 keys) {
                if (keys & HidNpadButton_A) {
                    if (g_client.SetActiveProfile(i)) {
                        (void)slot_idx;
                        RefreshProfileMarkers();
                    }
                    return true;
                }
                return false;
            });
            m_profile_items[m_profile_count] = item;
            ++m_profile_count;
            list->addItem(item);
        }

        frame->setContent(list);
        return frame;
    }

    void update() override {
        if (!g_client.IsConnected()) return;
        if (++m_tick % 30 != 0) return; // Refresh stats twice per second

        nxproxy::ControlStatus st{};
        if (!g_client.GetStatus(st)) return;

        if (m_status_item) {
            m_status_item->setValue(MitmStateToString(st.mitm_state));
        }
        if (m_stats_item) {
            char buf[48];
            std::snprintf(buf, sizeof(buf), "%llu / %llu pkts",
                          static_cast<unsigned long long>(st.udp_tx_packets),
                          static_cast<unsigned long long>(st.udp_rx_packets));
            m_stats_item->setValue(buf);
        }
        if (m_sessions_item) {
            char buf[48];
            std::snprintf(buf, sizeof(buf), "%llu / %llu (err:%llu)",
                          static_cast<unsigned long long>(st.tcp_connections),
                          static_cast<unsigned long long>(st.udp_sessions_active),
                          static_cast<unsigned long long>(st.errors));
            m_sessions_item->setValue(buf);
        }
    }

private:
    void RefreshProfileMarkers() {
        nxproxy::ControlStatus st{};
        if (!g_client.GetStatus(st)) return;
        if (m_enable_toggle) m_enable_toggle->setState(st.enabled != 0);
        if (m_udp_toggle)    m_udp_toggle->setState(st.udp_enabled != 0);
        for (u32 i = 0; i < m_profile_count; ++i) {
            if (!m_profile_items[i]) continue;
            nxproxy::ControlProfileSummary sum{};
            if (g_client.GetProfileSummary(i, sum)) {
                m_profiles[i] = sum;
            }
            char val[80];
            std::snprintf(val, sizeof(val), "%s:%u%s",
                          m_profiles[i].host, m_profiles[i].port,
                          (i == st.active_profile_index) ? " *" : "");
            m_profile_items[i]->setValue(val);
        }
    }

    tsl::elm::ListItem* m_status_item   = nullptr;
    tsl::elm::ListItem* m_stats_item    = nullptr;
    tsl::elm::ListItem* m_sessions_item = nullptr;
    tsl::elm::ListItem* m_ping_item     = nullptr;
    tsl::elm::ListItem* m_reload_item   = nullptr;
    tsl::elm::ToggleListItem* m_enable_toggle = nullptr;
    tsl::elm::ToggleListItem* m_udp_toggle    = nullptr;
    tsl::elm::ListItem* m_profile_items[nxproxy::kMaxProfiles] = {};
    nxproxy::ControlProfileSummary m_profiles[nxproxy::kMaxProfiles] = {};
    u32 m_profile_count = 0;
    u32 m_tick = 0;
};

class NxProxyOverlay : public tsl::Overlay {
public:
    void initServices() override {
        smInitialize();
    }

    void exitServices() override {
        g_client.Disconnect();
        smExit();
    }

    std::unique_ptr<tsl::Gui> loadInitialGui() override {
        return initially<MainGui>();
    }
};

} // namespace

int main(int argc, char** argv) {
    return tsl::loop<NxProxyOverlay>(argc, argv);
}
