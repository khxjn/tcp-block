#include <cstdio>
#include <iostream>
#include <cstring>
#include <pcap.h>
#include "tcp-block.h"

void usage() {
    printf("syntax: ./tcp-block <interface> <pattern>\n");
    printf("sample: ./tcp-block wlan0 \"Host: test.gilgil.net\"\n");
}

int main(int argc, char* argv[]) {
    if (argc != 3) {
        usage();
        return -1;
    }

    char* dev = argv[1];
    char* pattern = argv[2];
    char errbuf[PCAP_ERRBUF_SIZE];
    
    if (!get_mac(dev, &my_mac)) {
        printf("Failed to get MAC address for interface %s\n", dev);
        return -1;
    }

    pcap_t* handle = pcap_open_live(dev, BUFSIZ, 1, 10, errbuf);
    if (handle == nullptr) {
        printf("couldn't open device %s(%s)\n", dev, errbuf);
        return -1;
    }       
    
    struct pcap_pkthdr* header;
    const u_char* packet;
    
    while (true) {
        int res = pcap_next_ex(handle, &header, &packet);
        if (res == 0) continue;
        if (res == PCAP_ERROR || res == PCAP_ERROR_BREAK) {
            printf("pcap_next_ex return %d(%s)\n", res, pcap_geterr(handle));
            break;
        }
        
        Eth_hdr* eth_hdr = (Eth_hdr*)packet;
        if (ntohs(eth_hdr->type) != 0x0800) continue;
        
        Ipv4_hdr* ip_hdr = (Ipv4_hdr*)(packet + sizeof(Eth_hdr));
        if (ip_hdr->protocol != 0x06) continue;
        
        Tcp_hdr* tcp_hdr = (Tcp_hdr*)(packet + sizeof(Eth_hdr) + ip_hdr->get_ihl());
        int data_len = header->caplen - sizeof(Eth_hdr) - ip_hdr->get_ihl() - tcp_hdr->get_header_len();
        
        if (data_len >= strlen(pattern)) {
            char* data = (char*)(packet + (header->caplen - data_len));
            for (int i = 0; i <= data_len - strlen(pattern); i++) {
                if (strncmp(data + i, pattern, strlen(pattern)) == 0) {
                    printf("detect\n");
                    
                    send_rst(packet, handle);
                    send_warning(packet);
                    
                    printf("send packet\n");
                    break;
                }
            }
        }
    }
    
    pcap_close(handle);
    return 0;
}