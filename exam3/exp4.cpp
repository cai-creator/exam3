#include "exp4.h"
#include "exp3.h" // 复用实验3的公共函数

#define HUSTOJ_LOCAL_IP "172.29.197.128"

ofstream access_log;

void packet_handler_exp4(u_char* user, const struct pcap_pkthdr* hdr, const u_char* packet) {
    ether_header* eth = (ether_header*)packet;
    if (ntohs(eth->ether_type) != 0x0800) return;

    ip_header* ip = (ip_header*)(packet + sizeof(ether_header));
    int ip_header_len = (ip->ver_ihl & 0x0F) * 4;
    if (ip->proto != 6) return;

    char src_ip[16], dst_ip[16];
    snprintf(src_ip, 16, "%d.%d.%d.%d", ip->saddr.byte1, ip->saddr.byte2, ip->saddr.byte3, ip->saddr.byte4);
    snprintf(dst_ip, 16, "%d.%d.%d.%d", ip->daddr.byte1, ip->daddr.byte2, ip->daddr.byte3, ip->daddr.byte4);

    if (strcmp(src_ip, HUSTOJ_LOCAL_IP) != 0 && strcmp(dst_ip, HUSTOJ_LOCAL_IP) != 0) {
        return;
    }

    char src_mac[18], dst_mac[18];
    snprintf(src_mac, 18, "%02X-%02X-%02X-%02X-%02X-%02X",
        eth->ether_shost[0], eth->ether_shost[1], eth->ether_shost[2],
        eth->ether_shost[3], eth->ether_shost[4], eth->ether_shost[5]);
    snprintf(dst_mac, 18, "%02X-%02X-%02X-%02X-%02X-%02X",
        eth->ether_dhost[0], eth->ether_dhost[1], eth->ether_dhost[2],
        eth->ether_dhost[3], eth->ether_dhost[4], eth->ether_dhost[5]);

    char time_buf[20];
    format_time(hdr->ts.tv_sec, time_buf);

    tcp_header* tcp = (tcp_header*)(packet + sizeof(ether_header) + ip_header_len);
    int tcp_header_len = ((tcp->th_offx2 & 0xF0) >> 4) * 4;
    int payload_len = ntohs(ip->tlen) - ip_header_len - tcp_header_len;
    if (payload_len <= 0) return;

    const u_char* payload = packet + sizeof(ether_header) + ip_header_len + tcp_header_len;
    string payload_str((char*)payload, payload_len);

    if (strcmp(dst_ip, HUSTOJ_LOCAL_IP) == 0 &&
        (payload_str.find("GET ") == 0 || payload_str.find("POST ") == 0)) {

        string method;
        size_t method_end = payload_str.find(" ");
        if (method_end != string::npos) method = payload_str.substr(0, method_end);

        string url;
        size_t url_start = method_end + 1;
        size_t url_end = payload_str.find(" ", url_start);
        if (url_end != string::npos) url = payload_str.substr(url_start, url_end - url_start);

        string host = HUSTOJ_LOCAL_IP;

        access_log << time_buf << "," << src_mac << "," << src_ip << ","
            << dst_mac << "," << dst_ip << "," << method << "," << url << "," << host << endl;
        access_log.flush();

        cout << "[HUSTOJ Access] " << method << " " << url << endl;
    }
}

int run_experiment4() {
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
    cout << "===== [Experiment 4] Available Adapters =====" << endl;
    cout << "Tip: Select Hyper-V Virtual Ethernet Adapter for local HUSTOJ" << endl;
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

    cout << "\nEnter adapter number (select Hyper-V Virtual Ethernet): ";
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
    cout << "Tip: Open http://" << HUSTOJ_LOCAL_IP << " in browser to generate traffic" << endl;

    access_log.open("hustoj_access_log.csv", ios::out);
    access_log << "Time,Source MAC,Source IP,Destination MAC,Destination IP,Method,URL,Host" << endl;
    pcap_loop(g_handle, 0, packet_handler_exp4, nullptr);

    pcap_close(g_handle);
    g_handle = nullptr;
    access_log.close();
    WSACleanup();

    cout << "Capture stopped. Log saved: hustoj_access_log.csv" << endl;
    system("pause");
    return 0;
}