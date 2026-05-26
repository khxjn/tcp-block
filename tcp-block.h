#ifndef TCP_BLOCK_H
#define TCP_BLOCK_H

#include <pcap.h>
#include "struct_hdr.h" 

extern Mac my_mac; 

uint16_t calc_checksum(uint16_t* data, int len);
void send_rst(const u_char* origin, pcap_t* handle);
void send_warning(const u_char* origin);
bool get_mac(const char* dev, Mac* mac_addr);

#endif 