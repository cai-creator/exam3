#include "exp3.h"

map<pair<string, string>, unsigned long> src_stats;
map<pair<string, string>, unsigned long> dst_stats;
ofstream log_file;
ofstream stat_file;

void format_time(time_t t, char* buf) {
    tm tm_info;
    localtime_s(&tm_info, &t);
    strftime(buf, 20, "%Y-%m-%d %H:%M:%S", &tm_info);
}

BOOL WINAPI console_handler(DWORD signal) {
    if (signal == CTRL_C_EVENT) {
        cout << "\nStopping capture..." << endl;
        g_running = false;
        if (g_handle) {
            pcap_breakloop(g_handle);
        }
        return TRUE;
    }
    return FALSE;
}

void do_stats_internal() {
    char time_buf[20];
    time_t now = time(nullptr);
    format_time(now, time_buf);

    for (auto& item : src_stats) {
        stat_file << time_buf << ",SRC," << item.first.first << "," << item.first.second << "," << item.second << endl;
    }
    for (auto& item : dst_stats) {
        stat_file << time_buf << ",DST," << item.first.first << "," << item.first.second << "," << item.second << endl;
    }
    stat_file.flush();

    src_stats.clear();
    dst_stats.clear();

    cout << "[" << time_buf << "] 1-minute traffic statistics completed" << endl;
}

void stats_thread() {
    while (g_running) {
        this_thread::sleep_for(chrono::seconds(60));
        if (g_running) {
            do_stats_internal();
        }
    }
}

void packet_handler_exp3(u_char* user, const struct pcap_pkthdr* hdr, const u_char* packet) {
    ether_header* eth = (ether_header*)packet;
    if (ntohs(eth->ether_type) != 0x0800) {
        return;
    }

    ip_header* ip = (ip_header*)(packet + sizeof(ether_header));

    char src_mac[18], dst_mac[18];
    snprintf(src_mac, 18, "%02X-%02X-%02X-%02X-%02X-%02X",
        eth->ether_shost[0], eth->ether_shost[1], eth->ether_shost[2],
        eth->ether_shost[3], eth->ether_shost[4], eth->ether_shost[5]);
    snprintf(dst_mac, 18, "%02X-%02X-%02X-%02X-%02X-%02X",
        eth->ether_dhost[0], eth->ether_dhost[1], eth->ether_dhost[2],
        eth->ether_dhost[3], eth->ether_dhost[4], eth->ether_dhost[5]);

    char src_ip[16], dst_ip[16];
    snprintf(src_ip, 16, "%d.%d.%d.%d",
        ip->saddr.byte1, ip->saddr.byte2, ip->saddr.byte3, ip->saddr.byte4);
    snprintf(dst_ip, 16, "%d.%d.%d.%d",
        ip->daddr.byte1, ip->daddr.byte2, ip->daddr.byte3, ip->daddr.byte4);

    char time_buf[20];
    format_time(hdr->ts.tv_sec, time_buf);

    log_file << time_buf << "," << src_mac << "," << src_ip << ","
        << dst_mac << "," << dst_ip << "," << hdr->len << endl;
    log_file.flush();

    src_stats[{src_mac, src_ip}] += hdr->len;
    dst_stats[{dst_mac, dst_ip}] += hdr->len;
}

int run_experiment3() {
    char errbuf[PCAP_ERRBUF_SIZE];
    WSADATA wsaData;

    WSAStartup(MAKEWORD(2, 2), &wsaData);
    SetConsoleCtrlHandler(console_handler, TRUE);

    pcap_if_t* all_devs;
    if (pcap_findalldevs(&all_devs, errbuf) == -1) {
        cerr << "Failed to get device list: " << errbuf << endl;
        return 1;
    }

    int dev_num = 0;
    pcap_if_t* dev;
    cout << "===== [Experiment 3] Available Adapters =====" << endl;
    for (dev = all_devs; dev != nullptr; dev = dev->next) {
        cout << ++dev_num << ": " << dev->name;
        if (dev->description) {
            cout << " (" << dev->description << ")" << endl;
        }
        else {
            cout << " (No description)" << endl;
        }
    }

    if (dev_num == 0) {
        cout << "No adapters found." << endl;
        return 1;
    }

    cout << "\nEnter adapter number: ";
    int select_num;
    cin >> select_num;
    if (select_num < 1 || select_num > dev_num) {
        cout << "Invalid number!" << endl;
        return 1;
    }

    dev = all_devs;
    for (int i = 1; i < select_num; i++) {
        dev = dev->next;
    }

    g_handle = pcap_open_live(dev->name, 65536, 1, 1000, errbuf);
    if (g_handle == nullptr) {
        cerr << "Failed to open adapter: " << errbuf << endl;
        return 1;
    }
    pcap_freealldevs(all_devs);
    cout << "Adapter opened. Starting capture..." << endl;

    log_file.open("pcap_packet_log.csv", ios::out);
    log_file << "Time,Source MAC,Source IP,Destination MAC,Destination IP,Frame Length" << endl;
    stat_file.open("pcap_traffic_stats.csv", ios::out);
    stat_file << "Stat Time,Type,MAC Address,IP Address,Total Bytes" << endl;

    thread stats_t(stats_thread);
    stats_t.detach();

    pcap_loop(g_handle, 0, packet_handler_exp3, nullptr);

    pcap_close(g_handle);
    g_handle = nullptr;
    log_file.close();
    stat_file.close();
    WSACleanup();

    cout << "Capture stopped. All logs saved!" << endl;
    system("pause");
    return 0;
}