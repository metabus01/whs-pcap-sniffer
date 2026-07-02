/*
 * sniff.c  -  PCAP 기반 패킷 스니퍼
 * White Hat School 4기 - 네트워크 보안 과제 (PCAP Programming)
 *
 * 기능: TCP 패킷을 캡처하여 아래 정보를 출력한다.
 *   - Ethernet Header : src/dst MAC
 *   - IP Header       : src/dst IP
 *   - TCP Header      : src/dst Port
 *   - HTTP Message    : TCP 페이로드(응용 계층 데이터)
 *
 * 컴파일: gcc -o sniff sniff.c -lpcap
 * 실행  : sudo ./sniff
 */

#include <pcap.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <ctype.h>
#include <arpa/inet.h>
#include "myheader.h"

/* 캡처할 네트워크 인터페이스 이름.
 * `ip -br address` 로 확인한 이름으로 바꾸면 된다. (이 VM은 enp0s1) */
#define DEVICE "enp0s1"

/* 페이로드(HTTP 메시지)를 사람이 읽을 수 있게 출력.
 * 출력 가능한 문자는 그대로, 그 외(제어문자 등)는 '.'으로 표시. */
void print_payload(const u_char *payload, int len) {
    for (int i = 0; i < len; i++) {
        unsigned char c = payload[i];
        if (isprint(c) || c == '\n' || c == '\r' || c == '\t')
            putchar(c);
        else
            putchar('.');
    }
    putchar('\n');
}

/* pcap_loop 이 패킷 하나 잡을 때마다 호출하는 콜백 함수.
 * packet : Ethernet 헤더부터 시작하는 원본 바이트 덩어리 */
void got_packet(u_char *args, const struct pcap_pkthdr *header,
                const u_char *packet) {

    /* ---------- 1) Ethernet 헤더 (항상 14바이트) ---------- */
    struct ethheader *eth = (struct ethheader *)packet;

    /* IP 패킷(0x0800)이 아니면 무시 (ARP 등 제외) */
    if (ntohs(eth->ether_type) != 0x0800)
        return;

    /* ---------- 2) IP 헤더 (길이 가변) ---------- */
    /* Ethernet(14바이트) 다음 위치를 IP 헤더로 캐스팅 */
    struct ipheader *ip = (struct ipheader *)(packet + sizeof(struct ethheader));

    /* ★ IP 헤더 실제 길이 = IHL 필드 * 4 (옵션이 있으면 20보다 커짐) */
    int ip_header_len = ip->iph_ihl * 4;

    /* TCP 패킷만 대상으로 진행 (UDP/ICMP 무시) */
    if (ip->iph_protocol != IPPROTO_TCP)
        return;

    /* ---------- 3) TCP 헤더 (길이 가변) ---------- */
    /* IP 헤더 시작점에서 ip_header_len 만큼 이동 → TCP 헤더 */
    struct tcpheader *tcp =
        (struct tcpheader *)((u_char *)ip + ip_header_len);

    /* ★ TCP 헤더 실제 길이 = data offset 필드 * 4 */
    int tcp_header_len = tcp->tcp_offset * 4;

    /* ---------- 출력 ---------- */
    printf("\n===================== TCP Packet =====================\n");

    /* Ethernet Header : MAC 주소 */
    printf("[Ethernet Header]\n");
    printf("   Src MAC : %02x:%02x:%02x:%02x:%02x:%02x\n",
           eth->ether_shost[0], eth->ether_shost[1], eth->ether_shost[2],
           eth->ether_shost[3], eth->ether_shost[4], eth->ether_shost[5]);
    printf("   Dst MAC : %02x:%02x:%02x:%02x:%02x:%02x\n",
           eth->ether_dhost[0], eth->ether_dhost[1], eth->ether_dhost[2],
           eth->ether_dhost[3], eth->ether_dhost[4], eth->ether_dhost[5]);

    /* IP Header : IP 주소
     * inet_ntoa 는 내부에 정적 버퍼 1개를 쓰므로, 한 printf 안에서 두 번
     * 호출하면 값이 덮어써진다. 그래서 줄을 나누어 따로 출력한다. */
    printf("[IP Header]\n");
    printf("   Src IP  : %s\n", inet_ntoa(ip->iph_sourceip));
    printf("   Dst IP  : %s\n", inet_ntoa(ip->iph_destip));

    /* TCP Header : 포트 (2바이트 → ntohs 로 바이트 순서 변환 필수) */
    printf("[TCP Header]\n");
    printf("   Src Port: %d\n", ntohs(tcp->tcp_sport));
    printf("   Dst Port: %d\n", ntohs(tcp->tcp_dport));

    /* ---------- 4) HTTP Message (페이로드) ---------- */
    /* 페이로드 시작 = Ethernet(14) + IP 헤더 + TCP 헤더 그 다음 */
    int header_total = sizeof(struct ethheader) + ip_header_len + tcp_header_len;
    const u_char *payload = packet + header_total;

    /* 페이로드 길이 = (IP 전체 길이) - IP 헤더 - TCP 헤더 */
    int payload_len = ntohs(ip->iph_len) - ip_header_len - tcp_header_len;

    /* 실제로 캡처된 바이트(caplen)를 넘지 않도록 보정 (안전장치) */
    int captured_remain = header->caplen - header_total;
    if (payload_len > captured_remain) payload_len = captured_remain;

    printf("[HTTP Message]\n");
    if (payload_len > 0) {
        print_payload(payload, payload_len);
    } else {
        printf("   (no payload - 예: SYN/ACK 등 데이터 없는 패킷)\n");
    }
}

int main(void) {
    char errbuf[PCAP_ERRBUF_SIZE];
    pcap_t *handle;
    struct bpf_program fp;
    char filter_exp[] = "tcp";       /* TCP 패킷만 캡처 */
    bpf_u_int32 net = 0;

    /* ① 인터페이스 열기 (3번째 인자 1 = promiscuous mode ON) */
    handle = pcap_open_live(DEVICE, BUFSIZ, 1, 1000, errbuf);
    if (handle == NULL) {
        fprintf(stderr, "Couldn't open device %s: %s\n", DEVICE, errbuf);
        return 2;
    }

    /* ② 필터 컴파일 + 적용 ("tcp") */
    if (pcap_compile(handle, &fp, filter_exp, 0, net) == -1) {
        fprintf(stderr, "Couldn't parse filter %s: %s\n",
                filter_exp, pcap_geterr(handle));
        return 2;
    }
    if (pcap_setfilter(handle, &fp) == -1) {
        fprintf(stderr, "Couldn't install filter %s: %s\n",
                filter_exp, pcap_geterr(handle));
        return 2;
    }

    printf("Sniffing on [%s] with filter \"%s\" ...\n", DEVICE, filter_exp);
    printf("(Ctrl+C 로 종료)\n");

    /* ③ 캡처 루프: 패킷마다 got_packet 호출 (-1 = 무한) */
    pcap_loop(handle, -1, got_packet, NULL);

    /* ④ 정리 */
    pcap_freecode(&fp);
    pcap_close(handle);
    return 0;
}
