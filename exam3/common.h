#pragma once
#ifndef COMMON_H
#define COMMON_H

#define WIN32
#define _WIN32
#define WPCAP
#define _CRT_SECURE_NO_WARNINGS

#include <iostream>
#include <fstream>
#include <string>
#include <map>
#include <thread>
#include <chrono>
#include <ctime>
#include <pcap.h>
#include <winsock2.h>
#include <windows.h>

using namespace std;

// ========== 公共协议结构体 ==========
typedef struct ether_header {
    u_char ether_dhost[6];
    u_char ether_shost[6];
    u_short ether_type;
} ether_header;

typedef struct ip_address {
    u_char byte1;
    u_char byte2;
    u_char byte3;
    u_char byte4;
} ip_address;

typedef struct ip_header {
    u_char  ver_ihl;
    u_char  tos;
    u_short tlen;
    u_short identification;
    u_short flags_fo;
    u_char  ttl;
    u_char  proto;
    u_short crc;
    ip_address  saddr;
    ip_address  daddr;
} ip_header;

// ========== 公共全局变量声明 ==========
extern pcap_t* g_handle;
extern bool g_running;

// ========== 公共函数声明 ==========
void format_time(time_t t, char* buf);
BOOL WINAPI console_handler(DWORD signal);

#endif