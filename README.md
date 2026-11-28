# whs-pcap-sniffer

화이트햇 스쿨 4기 네트워크 보안 과제(PCAP Programming). libpcap으로 TCP 패킷을 캡처해 계층별 헤더 정보를 출력하는 C 프로그램입니다.

## 출력 항목
- Ethernet Header: 출발지/목적지 MAC
- IP Header: 출발지/목적지 IP
- TCP Header: 출발지/목적지 포트
- HTTP Message: TCP 페이로드 (출력 가능한 문자만 표시)

## 구현 포인트
- IP 헤더 길이는 IHL x 4, TCP 헤더 길이는 data offset x 4로 계산해 옵션이 붙은 패킷에서도 페이로드 위치를 정확히 찾습니다.
- 페이로드 길이를 실제 캡처 길이(caplen)로 보정해 버퍼 범위 밖을 읽지 않습니다.
- inet_ntoa는 내부 정적 버퍼를 공유하므로 출발지/목적지 IP를 따로 출력합니다.
- BPF 필터 "tcp"와 promiscuous 모드로 캡처합니다.

## 빌드 / 실행
```bash
gcc -o sniff sniff.c -lpcap
sudo ./sniff
```
캡처할 인터페이스는 sniff.c의 DEVICE 값(기본 enp0s1)을 `ip -br address`로 확인한 이름으로 바꿔서 사용합니다.
