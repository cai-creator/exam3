#ifndef EXP5_H
#define EXP5_H

#include "common.h"

#define FTP_LOCAL_IP "172.29.197.128"

typedef struct tcp_header {
    u_short th_sport;
    u_short th_dport;
    u_int th_seq;
    u_int th_ack;
    u_char th_offx2;
    u_char th_flags;
    u_short th_win;
    u_short th_sum;
    u_short th_urp;
} tcp_header;

extern ofstream ftp_log;
extern map<string, string> ftp_user_cache;

void packet_handler_exp5(u_char* user, const struct pcap_pkthdr* hdr, const u_char* packet);
int run_experiment5();

#endif