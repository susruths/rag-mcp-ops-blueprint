#include <chrono>
#include <cstdint>
#include <cstring>
#include <functional>
#include <iostream>
#include <memory>
#include <string>
#include <thread>
#include <unordered_map>
#include <vector>

/*
    Compile using MSVC Developer Powershell Command Prompt:
    cl /EHsc /Zi /Od /MD /Fe:session_router.exe samples\repros\session_router.cpp

    # Case 1: Subtle memory leak dump
    .\session_router.exe --mode leak
    
    # In a second terminal:
    procdump -ma session_router.exe C:\dumps\session_leak.dmp

    # Case 2: Memory footprint bloat dump (zero leak)
    .\session_router.exe --mode footprint
    
    # In a second terminal:
    procdump -ma session_router.exe C:\dumps\session_footprint.dmp
*/


#ifdef _WIN32
#include <windows.h>
#endif

// ============================================================================
// SCENARIO 2 STRUCT: Poorly aligned + oversized fixed inline scratch buffer
// ============================================================================
struct RouteCacheEntry {
    bool is_active;            // 1 byte + 7 bytes padding
    uint64_t flow_hash;        // 8 bytes
    uint8_t flags;             // 1 byte + 7 bytes padding
    uint64_t packet_count;     // 8 bytes
    char inline_scratch[1024]; // Fixed 1 KB buffer allocated for every entry
};

// ============================================================================
// SCENARIO 1 CLASSES: Subtle std::shared_ptr ownership cycle (no raw new/delete)
// ============================================================================
class TelemetryBus {
public:
    using Handler = std::function<void(uint64_t seq)>;

    void register_listener(uint64_t id, Handler cb) {
        listeners_[id] = std::move(cb);
    }

    void unregister_listener(uint64_t id) {
        listeners_.erase(id);
    }

private:
    std::unordered_map<uint64_t, Handler> listeners_;
};

class ClientSession : public std::enable_shared_from_this<ClientSession> {
public:
    explicit ClientSession(uint64_t id)
        : session_id_(id), packet_ring_(2048, 0xAB) {}  // 2 KB payload per session

    virtual ~ClientSession() = default;

    // BUG: Capturing `shared_from_this()` by value inside a lambda stored on
    // `on_event_` creates a strong reference cycle:
    //   ClientSession -> on_event_ -> shared_ptr<ClientSession>
    void attach(TelemetryBus& bus, bool register_on_bus) {
        auto self = shared_from_this();
        on_event_ = [self](uint64_t seq) {
            if (!self->packet_ring_.empty()) {
                self->packet_ring_[seq % self->packet_ring_.size()] =
                    static_cast<uint8_t>(seq & 0xFF);
            }
        };

        if (register_on_bus) {
            bus.register_listener(session_id_, on_event_);
        }
    }

private:
    uint64_t session_id_;
    std::vector<uint8_t> packet_ring_;
    TelemetryBus::Handler on_event_;
};

class SessionManager {
public:
    void open_session(uint64_t id, TelemetryBus& bus) {
        auto session = std::make_shared<ClientSession>(id);
        session->attach(bus, /*register_on_bus=*/(id % 10 != 0));
        active_sessions_[id] = session;
    }

    void close_session(uint64_t id, TelemetryBus& bus) {
        // Looks clean in code review: erases from both maps.
        // Refcount drops 2 -> 1 instead of 1 -> 0 for self-capturing lambdas.
        bus.unregister_listener(id);
        active_sessions_.erase(id);
    }

    size_t active_count() const { return active_sessions_.size(); }

private:
    std::unordered_map<uint64_t, std::shared_ptr<ClientSession>> active_sessions_;
};

// ============================================================================
// RUNNERS
// ============================================================================
static void print_pid_banner(const char* mode) {
#ifdef _WIN32
    std::cout << "[session_router] Mode=" << mode
              << " | PID=" << GetCurrentProcessId() << "\n";
#else
    std::cout << "[session_router] Mode=" << mode << "\n";
#endif
}

static void run_leak_scenario(uint64_t iterations) {
    TelemetryBus bus;
    SessionManager mgr;

    std::cout << "Running " << iterations << " open/close session cycles...\n";
    for (uint64_t id = 1; id <= iterations; ++id) {
        mgr.open_session(id, bus);
        mgr.close_session(id, bus);
    }

    std::cout << "Active sessions reported by manager: " << mgr.active_count() << "\n";
    std::cout << "Capture dump now (e.g., procdump -ma <PID> C:\\dumps\\leak_t24.dmp)\n";
    std::this_thread::sleep_for(std::chrono::seconds(60));
}

static void run_footprint_scenario(size_t entries) {
    std::vector<RouteCacheEntry> cache(entries);
    for (size_t i = 0; i < cache.size(); ++i) {
        cache[i].is_active = true;
        cache[i].flow_hash = i * 2654435761ULL;
        cache[i].flags = 0x01;
        cache[i].packet_count = 0;
        // Simulate only ~2% of entries actually needing the scratch buffer
        if (i % 50 == 0) {
            std::memset(cache[i].inline_scratch, 0x42, sizeof(cache[i].inline_scratch));
        }
    }

    const size_t total_bytes = cache.size() * sizeof(RouteCacheEntry);
    std::cout << "RouteCacheEntry sizeof = " << sizeof(RouteCacheEntry) << " bytes\n";
    std::cout << "Live entries = " << cache.size()
              << " | Steady-state table = " << (total_bytes / (1024 * 1024)) << " MB (zero leak)\n";
    std::cout << "Capture dump now (e.g., procdump -ma <PID> C:\\dumps\\footprint.dmp)\n";
    std::this_thread::sleep_for(std::chrono::seconds(60));
}

int main(int argc, char* argv[]) {
    std::string mode = "leak";
    if (argc >= 3 && std::string(argv[1]) == "--mode") {
        mode = argv[2];
    }

    print_pid_banner(mode.c_str());

    if (mode == "leak") {
        run_leak_scenario(20000);
    } else if (mode == "footprint") {
        run_footprint_scenario(20000);
    } else {
        std::cerr << "Usage: session_router --mode <leak|footprint>\n";
        return 1;
    }
    return 0;
}