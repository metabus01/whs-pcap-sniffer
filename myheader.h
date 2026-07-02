#ifndef MYHEADER_H
#define MYHEADER_H

#include <arpa/inet.h>   // in_addr, ntohs, inet_ntoa 등

/* ===================== Ethernet 헤더 (항상 14바이트 고정) ===================== */
struct ethheader {
    u_char  ether_dhost[6];   // 도착지 MAC 주소 (6바이트)
    u_char  ether_shost[6];   // 출발지 MAC 주소 (6바이트)
    u_short ether_type;       // 다음 프로토콜 타입: 0x0800=IP, 0x0806=ARP (2바이트)
};

/* ===================== IP 헤더 (길이 가변: iph_ihl * 4 바이트) ===================== */
struct ipheader {
    unsigned char      iph_ihl:4,        // IP 헤더 길이 (4바이트 단위 개수) ★
                       iph_ver:4;        // IP 버전 (보통 4)
    unsigned char      iph_tos;          // 서비스 타입
    unsigned short int iph_len;          // 전체 IP 패킷 길이 (헤더+데이터) ★ ntohs 필요
    unsigned short int iph_ident;        // 식별자
    unsigned short int iph_flag:3,       // 단편화 플래그
                       iph_offset:13;    // 단편화 오프셋
    unsigned char      iph_ttl;          // TTL
    unsigned char      iph_protocol;     // 상위 프로토콜: 6=TCP, 17=UDP, 1=ICMP ★
    unsigned short int iph_chksum;       // 헤더 체크섬
    struct in_addr     iph_sourceip;     // 출발지 IP 주소 (4바이트)
    struct in_addr     iph_destip;       // 도착지 IP 주소 (4바이트)
};

/* ===================== TCP 헤더 (길이 가변: tcp_offset * 4 바이트) ===================== */
/* 주의: 비트필드 순서는 리틀엔디안(x86) 기준입니다. Ubuntu VM(x86)에서 정상 동작. */
struct tcpheader {
    u_short tcp_sport;        // 출발지 포트 ★ ntohs 필요
    u_short tcp_dport;        // 도착지 포트 ★ ntohs 필요
    u_int   tcp_seq;          // 시퀀스 번호
    u_int   tcp_ack;          // ACK 번호
    u_char  tcp_resv:4,       // 예약 비트 (낮은 4비트)
            tcp_offset:4;     // 데이터 오프셋 = TCP 헤더 길이(4바이트 단위) ★
    u_char  tcp_flags;        // 제어 플래그 (SYN, ACK, FIN, RST 등)
    u_short tcp_win;          // 윈도우 크기
    u_short tcp_sum;          // 체크섬
    u_short tcp_urp;          // 긴급 포인터
};

#endif // MYHEADER_H
