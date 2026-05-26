#include "tcp-block.h" 
#include <vector>
#include <cstring>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>
#include <cstdio>
#include <sys/ioctl.h>
#include <net/if.h>

Mac my_mac; 

uint16_t calc_checksum(uint16_t* data, int len) {
    uint32_t sum = 0;
    while (len > 1) {
        sum += *data++;
        len -= 2;
    }
    if (len == 1) {
        sum += *(uint8_t*)data;
    }
    sum = (sum >> 16) + (sum & 0xffff);
    sum += (sum >> 16);
    return (uint16_t)(~sum);
}

void send_rst(const u_char* origin, pcap_t* handle) {
    Eth_hdr* org_eth = (Eth_hdr*)origin;
    Ipv4_hdr* org_ip = (Ipv4_hdr*)(origin + sizeof(Eth_hdr));
    Tcp_hdr* org_tcp = (Tcp_hdr*)(origin + sizeof(Eth_hdr) + org_ip->get_ihl());

    int org_iplen = org_ip->get_ihl();
    int org_tcplen = org_tcp->get_header_len();
    int data_len = ntohs(org_ip->ip_tot_len) - org_iplen - org_tcplen;

    int ethlen = sizeof(Eth_hdr);
    int iplen = sizeof(Ipv4_hdr);
    int tcplen = sizeof(Tcp_hdr);
    
    int packet_size = ethlen + iplen + tcplen;
    std::vector<uint8_t> rst_packet(packet_size, 0);

    memcpy(rst_packet.data(), org_eth, ethlen);
    memcpy(rst_packet.data() + ethlen, org_ip, iplen);
    memcpy(rst_packet.data() + ethlen + iplen, org_tcp, tcplen);

    Eth_hdr* eth = (Eth_hdr*)rst_packet.data();
    Ipv4_hdr* ip = (Ipv4_hdr*)(rst_packet.data() + ethlen);
    Tcp_hdr* tcp = (Tcp_hdr*)(rst_packet.data() + ethlen + iplen);

    eth->smac = my_mac;
    eth->dmac = org_eth->dmac;

    ip->ip_tot_len = htons(iplen + tcplen);
    ip->set_version(4, 5);
    ip->ip_checksum = 0;
    ip->ip_checksum = calc_checksum((uint16_t*)ip, iplen);

    tcp->tcp_dst = org_tcp->tcp_dst;
    tcp->tcp_src = org_tcp->tcp_src;
    tcp->seq_num = htonl(ntohl(org_tcp->seq_num) + data_len);
    tcp->ack_num = org_tcp->ack_num;
    tcp->set_offset(5);
    tcp->tcp_flags = 0x14; // RST | ACK
    tcp->window = 0;
    tcp->tcp_checksum = 0;
    tcp->urg_ptr = 0;

    Pseudo_hdr psh;
    psh.sip = ip->sip;
    psh.dip = ip->dip;
    psh.reserved = 0;
    psh.protocol = 6;
    psh.tcp_len = htons(tcplen);
    
    int psize = sizeof(Pseudo_hdr) + tcplen;
    std::vector<uint8_t> pseudo(psize, 0);
    memcpy(pseudo.data(), &psh, sizeof(Pseudo_hdr));
    memcpy(pseudo.data() + sizeof(Pseudo_hdr), tcp, tcplen);

    tcp->tcp_checksum = calc_checksum((uint16_t*)pseudo.data(), psize);
    
    int res = pcap_sendpacket(handle, rst_packet.data(), packet_size);
    if (res == -1) fprintf(stderr, "Error sending packet: %s\n", pcap_geterr(handle));
}

void send_warning(const u_char* origin) {
    Eth_hdr* org_eth = (Eth_hdr*)origin;
    Ipv4_hdr* org_ip = (Ipv4_hdr*)(origin + sizeof(Eth_hdr));
    Tcp_hdr* org_tcp = (Tcp_hdr*)(origin + sizeof(Eth_hdr) + org_ip->get_ihl());

    int org_iplen = org_ip->get_ihl();
    int org_tcplen = org_tcp->get_header_len();
    int data_len = ntohs(org_ip->ip_tot_len) - org_iplen - org_tcplen;

    const char warning[] = "HTTP/1.0 302 Redirect\r\nLocation: http://warning.or.kr\r\n\r\n";
    int warn_len = strlen(warning);

    int ethlen = sizeof(Eth_hdr);
    int iplen = sizeof(Ipv4_hdr);
    int tcplen = sizeof(Tcp_hdr);
    
    int packet_size = ethlen + iplen + tcplen + warn_len;
    std::vector<uint8_t> warn_packet(packet_size, 0);
    
    memcpy(warn_packet.data(), org_eth, ethlen);
    memcpy(warn_packet.data() + ethlen, org_ip, iplen);
    memcpy(warn_packet.data() + ethlen + iplen, org_tcp, tcplen);
    memcpy(warn_packet.data() + ethlen + iplen + tcplen, warning, warn_len);

    Eth_hdr* eth = (Eth_hdr*)warn_packet.data();
    Ipv4_hdr* ip = (Ipv4_hdr*)(warn_packet.data() + ethlen);
    Tcp_hdr* tcp = (Tcp_hdr*)(warn_packet.data() + ethlen + iplen);

    eth->smac = my_mac;
    eth->dmac = org_eth->smac;

    ip->sip = org_ip->dip;
    ip->dip = org_ip->sip;
    ip->ttl = 128;
    ip->ip_tot_len = htons(iplen + tcplen + warn_len);
    ip->set_version(4, 5);
    ip->ip_checksum = 0;
    ip->ip_checksum = calc_checksum((uint16_t*)ip, iplen);

    tcp->tcp_dst = org_tcp->tcp_src;
    tcp->tcp_src = org_tcp->tcp_dst;
    tcp->seq_num = org_tcp->ack_num;
    tcp->ack_num = htonl(ntohl(org_tcp->seq_num) + data_len);
    tcp->set_offset(5);
    tcp->tcp_flags = 0x19; // FIN | PSH | ACK
    tcp->tcp_checksum = 0;
    tcp->window = 0;
    tcp->urg_ptr = 0;

    Pseudo_hdr psh;
    psh.sip = ip->sip;
    psh.dip = ip->dip;
    psh.reserved = 0;
    psh.protocol = 6;
    psh.tcp_len = htons(tcplen + warn_len);
    
    int psize = sizeof(Pseudo_hdr) + tcplen + warn_len;
    std::vector<uint8_t> pseudo(psize, 0);
    memcpy(pseudo.data(), &psh, sizeof(Pseudo_hdr));
    memcpy(pseudo.data() + sizeof(Pseudo_hdr), tcp, tcplen + warn_len);
    
    tcp->tcp_checksum = calc_checksum((uint16_t*)pseudo.data(), psize);
    
    int sock = socket(AF_INET, SOCK_RAW, IPPROTO_RAW);
    struct sockaddr_in sin;
    memset(&sin, 0, sizeof(sin));
    sin.sin_family = AF_INET;
    sin.sin_addr.s_addr = ip->dip; 

    if (sendto(sock, warn_packet.data() + ethlen, iplen + tcplen + warn_len, 0, (struct sockaddr *)&sin, sizeof(sin)) < 0){
        perror("sendto failed");
    }

    close(sock);
}


bool get_mac(const char* dev, Mac* mac_addr) {
    int fd;
    struct ifreq ifr;

    fd = socket(AF_INET, SOCK_DGRAM, 0);
    if (fd < 0) {
        printf("couldn't create socket\n");
        return false;
    }

    strncpy(ifr.ifr_name, dev, IFNAMSIZ - 1);
    ifr.ifr_name[IFNAMSIZ - 1] = '\0'; 

    if (ioctl(fd, SIOCGIFHWADDR, &ifr) < 0) {
        printf("fail ioctl\n");
        close(fd);
        return false;
    }
    close(fd); 

    memcpy(mac_addr->mac, ifr.ifr_hwaddr.sa_data, 6);
    
    return true;
}