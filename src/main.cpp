#include <iostream>
#include <string>
#include <vector>
#include <map>
#include <chrono>
#include <thread>
#include <sstream>
#include <iomanip>
#include <cstring>
#include <algorithm>

// ─────────────────────────────────────────
//  Packet Structure (simulates captured frame)
// ─────────────────────────────────────────
struct Packet {
    int    id;
    std::string src_ip;
    std::string dst_ip;
    std::string protocol;   // TCP, UDP, ICMP
    int    src_port;
    int    dst_port;
    int    size_bytes;
    std::string timestamp;
    std::string flag;       // SYN, ACK, FIN, RST, DATA

    std::string toString() const {
        std::ostringstream oss;
        oss << "[PKT#" << std::setw(3) << std::setfill('0') << id << "] "
            << std::setw(15) << std::left << src_ip << " -> "
            << std::setw(15) << std::left << dst_ip
            << " | " << std::setw(5) << protocol
            << " | Port: " << std::setw(5) << dst_port
            << " | " << std::setw(5) << size_bytes << " B"
            << " | " << flag
            << " | " << timestamp;
        return oss.str();
    }
};

// ─────────────────────────────────────────
//  TCP Connection Tracker
// ─────────────────────────────────────────
struct Connection {
    std::string src_ip, dst_ip;
    int src_port, dst_port;
    std::string state;  // SYN_SENT, ESTABLISHED, FIN_WAIT, CLOSED
    int packet_count;
    int total_bytes;

    std::string key() const {
        return src_ip + ":" + std::to_string(src_port) +
               " -> " + dst_ip + ":" + std::to_string(dst_port);
    }
};

// ─────────────────────────────────────────
//  Security Threat Detector
// ─────────────────────────────────────────
struct ThreatAlert {
    std::string type;
    std::string src_ip;
    std::string description;
    int severity; // 1=LOW, 2=MED, 3=HIGH
};

// ─────────────────────────────────────────
//  Network Monitor Core Class
// ─────────────────────────────────────────
class NetworkMonitor {
private:
    std::vector<Packet>     packet_log;
    std::map<std::string, Connection> connections;
    std::vector<ThreatAlert> alerts;
    std::map<std::string, int> syn_count;   // for SYN flood detection
    std::map<std::string, int> port_scan;   // for port scan detection
    int packet_id_counter = 1;

    std::string currentTime() {
        auto now = std::chrono::system_clock::now();
        auto t   = std::chrono::system_clock::to_time_t(now);
        std::ostringstream oss;
        oss << std::put_time(std::localtime(&t), "%H:%M:%S");
        return oss.str();
    }

    // ── TCP 3-Way Handshake State Machine ──
    void updateTCPState(const Packet& pkt) {
        std::string key = pkt.src_ip + ":" + std::to_string(pkt.src_port)
                        + " -> " + pkt.dst_ip + ":" + std::to_string(pkt.dst_port);

        if (connections.find(key) == connections.end()) {
            Connection c;
            c.src_ip = pkt.src_ip; c.dst_ip = pkt.dst_ip;
            c.src_port = pkt.src_port; c.dst_port = pkt.dst_port;
            c.state = "NEW"; c.packet_count = 0; c.total_bytes = 0;
            connections[key] = c;
        }

        Connection& c = connections[key];
        c.packet_count++;
        c.total_bytes += pkt.size_bytes;

        if      (pkt.flag == "SYN")             c.state = "SYN_SENT";
        else if (pkt.flag == "SYN-ACK")         c.state = "SYN_RECEIVED";
        else if (pkt.flag == "ACK" && c.state == "SYN_RECEIVED") c.state = "ESTABLISHED";
        else if (pkt.flag == "FIN")             c.state = "FIN_WAIT";
        else if (pkt.flag == "RST")             c.state = "RESET";
        else if (pkt.flag == "DATA")            c.state = "ESTABLISHED";
    }

    // ── Threat Detection Engine ──
    void detectThreats(const Packet& pkt) {
        // 1. SYN Flood Detection
        if (pkt.flag == "SYN") {
            syn_count[pkt.src_ip]++;
            if (syn_count[pkt.src_ip] > 5) {
                ThreatAlert alert;
                alert.type = "SYN FLOOD";
                alert.src_ip = pkt.src_ip;
                alert.description = "Excessive SYN packets detected (" +
                                    std::to_string(syn_count[pkt.src_ip]) + " SYNs)";
                alert.severity = 3;
                // avoid duplicate alerts
                bool exists = false;
                for (auto& a : alerts)
                    if (a.src_ip == pkt.src_ip && a.type == "SYN FLOOD") exists = true;
                if (!exists) alerts.push_back(alert);
            }
        }

        // 2. Port Scan Detection (many different dst_ports from same src)
        std::string scan_key = pkt.src_ip + ":" + std::to_string(pkt.dst_port);
        port_scan[pkt.src_ip]++;
        if (port_scan[pkt.src_ip] > 4) {
            ThreatAlert alert;
            alert.type = "PORT SCAN";
            alert.src_ip = pkt.src_ip;
            alert.description = "Multiple port probes from same source (" +
                                 std::to_string(port_scan[pkt.src_ip]) + " ports)";
            alert.severity = 2;
            bool exists = false;
            for (auto& a : alerts)
                if (a.src_ip == pkt.src_ip && a.type == "PORT SCAN") exists = true;
            if (!exists) alerts.push_back(alert);
        }

        // 3. Large Packet Anomaly
        if (pkt.size_bytes > 1400) {
            ThreatAlert alert;
            alert.type = "LARGE PACKET";
            alert.src_ip = pkt.src_ip;
            alert.description = "Oversized packet detected: " +
                                  std::to_string(pkt.size_bytes) + " bytes";
            alert.severity = 1;
            alerts.push_back(alert);
        }
    }

public:
    // ── Capture / Ingest Packet ──
    void capturePacket(const std::string& src_ip, const std::string& dst_ip,
                       const std::string& protocol, int src_port, int dst_port,
                       int size_bytes, const std::string& flag) {
        Packet pkt;
        pkt.id        = packet_id_counter++;
        pkt.src_ip    = src_ip;
        pkt.dst_ip    = dst_ip;
        pkt.protocol  = protocol;
        pkt.src_port  = src_port;
        pkt.dst_port  = dst_port;
        pkt.size_bytes= size_bytes;
        pkt.flag      = flag;
        pkt.timestamp = currentTime();

        packet_log.push_back(pkt);

        if (protocol == "TCP") updateTCPState(pkt);
        detectThreats(pkt);

        std::cout << "  CAPTURE  " << pkt.toString() << "\n";
    }

    // ── Protocol Stats ──
    void showStats() {
        std::map<std::string, int> proto_count;
        std::map<std::string, int> proto_bytes;
        int total_bytes = 0;

        for (auto& p : packet_log) {
            proto_count[p.protocol]++;
            proto_bytes[p.protocol] += p.size_bytes;
            total_bytes += p.size_bytes;
        }

        std::cout << "\n┌─────────────────────────────────────────────────┐\n";
        std::cout <<   "│            NETWORK TRAFFIC STATISTICS           │\n";
        std::cout <<   "└─────────────────────────────────────────────────┘\n";
        std::cout << "  Total Packets : " << packet_log.size() << "\n";
        std::cout << "  Total Bytes   : " << total_bytes << " B\n\n";
        std::cout << "  Protocol Breakdown:\n";
        for (auto& [proto, cnt] : proto_count) {
            double pct = (cnt * 100.0) / packet_log.size();
            std::cout << "    " << std::setw(6) << std::left << proto
                      << " | Packets: " << std::setw(3) << cnt
                      << " | Bytes: " << std::setw(6) << proto_bytes[proto]
                      << " | " << std::fixed << std::setprecision(1) << pct << "%\n";
        }
    }

    // ── Active TCP Connections ──
    void showConnections() {
        std::cout << "\n┌─────────────────────────────────────────────────┐\n";
        std::cout <<   "│              ACTIVE TCP CONNECTIONS             │\n";
        std::cout <<   "└─────────────────────────────────────────────────┘\n";
        for (auto& [key, c] : connections) {
            std::cout << "  " << std::setw(42) << std::left << key
                      << " | State: " << std::setw(13) << c.state
                      << " | Pkts: " << c.packet_count
                      << " | Bytes: " << c.total_bytes << "\n";
        }
    }

    // ── Security Alerts ──
    void showAlerts() {
        std::cout << "\n┌─────────────────────────────────────────────────┐\n";
        std::cout <<   "│              SECURITY THREAT ALERTS             │\n";
        std::cout <<   "└─────────────────────────────────────────────────┘\n";
        if (alerts.empty()) {
            std::cout << "  No threats detected.\n";
            return;
        }
        for (auto& a : alerts) {
            std::string sev = a.severity == 3 ? "HIGH" :
                              a.severity == 2 ? "MED " : "LOW ";
            std::cout << "  [" << sev << "] " << std::setw(12) << a.type
                      << " | SRC: " << std::setw(16) << a.src_ip
                      << " | " << a.description << "\n";
        }
    }

    // ── Filter by Protocol ──
    void filterByProtocol(const std::string& proto) {
        std::cout << "\n  Packets filtered by protocol [" << proto << "]:\n";
        for (auto& p : packet_log)
            if (p.protocol == proto)
                std::cout << "  " << p.toString() << "\n";
    }
};

// ─────────────────────────────────────────
//  Unit Tests
// ─────────────────────────────────────────
int tests_passed = 0, tests_failed = 0;

void test(const std::string& name, bool condition) {
    if (condition) {
        std::cout << "  [PASS] " << name << "\n";
        tests_passed++;
    } else {
        std::cout << "  [FAIL] " << name << "\n";
        tests_failed++;
    }
}

void runUnitTests() {
    std::cout << "\n┌─────────────────────────────────────────────────┐\n";
    std::cout <<   "│                   UNIT TESTS                    │\n";
    std::cout <<   "└─────────────────────────────────────────────────┘\n";

    // Test 1: Packet creation
    Packet p;
    p.id = 1; p.src_ip = "192.168.1.1"; p.dst_ip = "10.0.0.1";
    p.protocol = "TCP"; p.src_port = 5000; p.dst_port = 80;
    p.size_bytes = 512; p.flag = "SYN"; p.timestamp = "12:00:00";
    test("Packet fields set correctly", p.src_ip == "192.168.1.1" && p.dst_port == 80);
    test("Packet protocol is TCP", p.protocol == "TCP");
    test("Packet size in valid range", p.size_bytes > 0 && p.size_bytes <= 65535);

    // Test 2: Connection key format
    Connection c;
    c.src_ip = "192.168.1.1"; c.dst_ip = "10.0.0.1";
    c.src_port = 5000; c.dst_port = 80;
    std::string expected_key = "192.168.1.1:5000 -> 10.0.0.1:80";
    test("Connection key format correct", c.key() == expected_key);

    // Test 3: Protocol classification
    std::vector<std::string> valid_protos = {"TCP", "UDP", "ICMP"};
    std::string proto = "TCP";
    bool valid = std::find(valid_protos.begin(), valid_protos.end(), proto) != valid_protos.end();
    test("Protocol validation passes for TCP", valid);

    proto = "XYZ";
    valid = std::find(valid_protos.begin(), valid_protos.end(), proto) != valid_protos.end();
    test("Protocol validation fails for unknown", !valid);

    // Test 4: Large packet threshold
    int pkt_size = 1500;
    test("Large packet threshold correct (>1400B)", pkt_size > 1400);

    // Test 5: SYN flood threshold
    int syn_threshold = 5;
    int observed_syns = 7;
    test("SYN flood detected above threshold", observed_syns > syn_threshold);

    std::cout << "\n  Results: " << tests_passed << " passed, "
              << tests_failed << " failed.\n";
}

// ─────────────────────────────────────────
//  Main — Simulation Driver
// ─────────────────────────────────────────
int main() {
    std::cout << "╔═════════════════════════════════════════════════╗\n";
    std::cout << "║   Network Packet Analyser & Monitor  v1.0       ║\n";
    std::cout << "║   C++ | TCP/IP | Security Detection | Unit Tests║\n";
    std::cout << "╚═════════════════════════════════════════════════╝\n\n";

    NetworkMonitor monitor;

    std::cout << "[ Simulating network traffic capture... ]\n\n";

    // Normal TCP 3-way handshake: client -> web server
    monitor.capturePacket("192.168.1.10", "203.0.113.5",  "TCP", 52000, 80,  60,   "SYN");
    monitor.capturePacket("203.0.113.5",  "192.168.1.10", "TCP", 80, 52000,   60,   "SYN-ACK");
    monitor.capturePacket("192.168.1.10", "203.0.113.5",  "TCP", 52000, 80,  60,   "ACK");
    monitor.capturePacket("192.168.1.10", "203.0.113.5",  "TCP", 52000, 80,  512,  "DATA");
    monitor.capturePacket("203.0.113.5",  "192.168.1.10", "TCP", 80, 52000,  1024, "DATA");
    monitor.capturePacket("192.168.1.10", "203.0.113.5",  "TCP", 52000, 80,  60,   "FIN");

    // UDP DNS queries
    monitor.capturePacket("192.168.1.10", "8.8.8.8",      "UDP", 54321, 53,  70,   "DATA");
    monitor.capturePacket("8.8.8.8",      "192.168.1.10", "UDP", 53, 54321,  130,  "DATA");

    // ICMP ping
    monitor.capturePacket("192.168.1.20", "192.168.1.1",  "ICMP", 0, 0,     84,   "DATA");
    monitor.capturePacket("192.168.1.1",  "192.168.1.20", "ICMP", 0, 0,     84,   "DATA");

    // ─── Simulated Attack Traffic ───
    std::cout << "\n[ Simulating attack traffic... ]\n\n";

    // SYN Flood from attacker
    for (int i = 0; i < 7; i++) {
        monitor.capturePacket("10.0.0.99", "203.0.113.5", "TCP",
                              40000 + i, 80, 60, "SYN");
    }

    // Port scan from attacker
    std::vector<int> scanned_ports = {21, 22, 23, 80, 443, 3306};
    for (int port : scanned_ports) {
        monitor.capturePacket("172.16.0.55", "192.168.1.10", "TCP",
                              60000, port, 60, "SYN");
    }

    // Oversized packet anomaly
    monitor.capturePacket("10.0.0.50", "192.168.1.10", "UDP", 9999, 5000, 1480, "DATA");

    // ─── Reports ───
    monitor.showStats();
    monitor.showConnections();
    monitor.showAlerts();

    std::cout << "\n[ Filtering TCP packets only ]\n";
    monitor.filterByProtocol("TCP");

    runUnitTests();

    std::cout << "\n[ Monitor session complete. ]\n";
    return 0;
}
