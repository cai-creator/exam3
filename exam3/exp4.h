#ifndef EXP4_H
#define EXP4_H

#include "common.h"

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

extern ofstream access_log;

void packet_handler_exp4(u_char* user, const struct pcap_pkthdr* hdr, const u_char* packet);
int run_experiment4();

#endif