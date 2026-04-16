#include "exp5.h"
#include "exp3.h"

ofstream ftp_log;
map<string, string> ftp_user_cache;

void packet_handler_exp5(u_char* user, const struct pcap_pkthdr* hdr, const u_char* packet) {
    ether_header* eth = (ether_header*)packet;
    if (ntohs(eth->ether_type) != 0x0800) return;

    ip_header* ip = (ip_header*)(packet + sizeof(ether_header));
    int ip_header_len = (ip->ver_ihl & 0x0F) * 4;
    if (ip->proto != 6) return;

    char src_ip[16], dst_ip[16];
    snprintf(src_ip, 16, "%d.%d.%d.%d", ip->saddr.byte1, ip->saddr.byte2, ip->saddr.byte3, ip->saddr.byte4);
    snprintf(dst_ip, 16, "%d.%d.%d.%d", ip->daddr.byte1, ip->daddr.byte2, ip->daddr.byte3, ip->daddr.byte4);

    if (strcmp(src_ip, FTP_LOCAL_IP) != 0 && strcmp(dst_ip, FTP_LOCAL_IP) != 0) {
        return;
    }

    tcp_header* tcp = (tcp_header*)(packet + sizeof(ether_header) + ip_header_len);
    if (ntohs(tcp->th_sport) != 21 && ntohs(tcp->th_dport) != 21) {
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

    int tcp_header_len = ((tcp->th_offx2 & 0xF0) >> 4) * 4;
    int payload_len = ntohs(ip->tlen) - ip_header_len - tcp_header_len;
    if (payload_len <= 0) return;

    const u_char* payload = packet + sizeof(ether_header) + ip_header_len + tcp_header_len;
    string payload_str((char*)payload, payload_len);

    char conn_key[64];
    if (strcmp(dst_ip, FTP_LOCAL_IP) == 0) {
        snprintf(conn_key, 64, "%s:%d", src_ip, ntohs(tcp->th_sport));
    }
    else {
        snprintf(conn_key, 64, "%s:%d", dst_ip, ntohs(tcp->th_dport));
    }

    if (payload_str.find("USER ") == 0) {
        size_t user_start = 5;
        size_t user_end = payload_str.find("\r\n", user_start);
        if (user_end == string::npos) user_end = payload_str.find("\n", user_start);
        if (user_end != string::npos) {
            string username = payload_str.substr(user_start, user_end - user_start);
            ftp_user_cache[conn_key] = username;
            cout << "[FTP Captured] Username: " << username << endl;
        }
    }

    else if (payload_str.find("PASS ") == 0) {
        size_t pass_start = 5;
        size_t pass_end = payload_str.find("\r\n", pass_start);
        if (pass_end == string::npos) pass_end = payload_str.find("\n", pass_start);
        if (pass_end != string::npos && ftp_user_cache.count(conn_key)) {
            string password = payload_str.substr(pass_start, pass_end - pass_start);
            ftp_user_cache[conn_key] += "|||" + password;
            cout << "[FTP Captured] Password: " << password << endl;
        }
    }

    else if (payload_str.find("230 ") == 0 || payload_str.find("530 ") == 0) {
        if (ftp_user_cache.count(conn_key)) {
            string cached = ftp_user_cache[conn_key];
            size_t split_pos = cached.find("|||");
            if (split_pos != string::npos) {
                string username = cached.substr(0, split_pos);
                string password = cached.substr(split_pos + 3);
                string status = (payload_str.find("230 ") == 0) ? "SUCCEED" : "FAILED";

                ftp_log << time_buf << "," << src_mac << "," << src_ip << ","
                    << dst_mac << "," << dst_ip << "," << username << "," << password << "," << status << endl;
                ftp_log.flush();

                cout << "[FTP Login Result] User: " << username << ", Status: " << status << endl;

                ftp_user_cache.erase(conn_key);
            }
        }
    }
}

int run_experiment5() {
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
    cout << "===== [Experiment 5] Available Adapters =====" << endl;
    cout << "Tip: Select Hyper-V Virtual Ethernet Adapter" << endl;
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
        cerr << "Please run VS as Administrator!" << endl;
        return 1;
    }
    pcap_freealldevs(all_devs);
    cout << "Adapter opened. Starting capture..." << endl;
    cout << "Tip: Use Windows CMD: ftp " << FTP_LOCAL_IP << endl;

    ftp_log.open("ftp_login_log.csv", ios::out);
    ftp_log << "Time,Source MAC,Source IP,Destination MAC,Destination IP,Username,Password,Status" << endl;

    pcap_loop(g_handle, 0, packet_handler_exp5, nullptr);

    pcap_close(g_handle);
    g_handle = nullptr;
    ftp_log.close();
    WSACleanup();

    cout << "Capture stopped. Log saved: ftp_login_log.csv" << endl;
    system("pause");
    return 0;
}