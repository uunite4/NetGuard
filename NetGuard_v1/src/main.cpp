#pragma comment(lib, "Ws2_32.lib")
#pragma comment(lib, "Iphlpapi.lib")

#include <iostream>
#include <vector>
#include <thread>
#include "pcapplusplus/PcapLiveDeviceList.h"
#include "pcapplusplus/SystemUtils.h"

#include "onPacketArrives.h"

int main()
{

    // STEP 1: PRINT OUT ALL INTERFACES.

    // Retrieve the list of all network interface devices available on the machine
    const std::vector<pcpp::PcapLiveDevice *> &devList = pcpp::PcapLiveDeviceList::getInstance().getPcapLiveDevicesList();

    const std::string InterfaceChoice = "Qualcomm Atheros QCA9377 Wireless Network Adapter";
    pcpp::PcapLiveDevice *selectedInterface = nullptr;

    if (devList.empty())
    {
        std::cout << "No network interfaces found!" << std::endl;
        return 1;
    }

    std::cout << "Found " << devList.size() << " network interfaces:\n"
              << std::endl;

    for (size_t i = 0; i < devList.size(); ++i)
    {
        pcpp::PcapLiveDevice *dev = devList[i];

        std::cout << "Interface #" << i << ":\n";
        std::cout << "  Description: " << dev->getDesc() << "\n";
        std::cout << "  IP Address:  " << dev->getIPv4Address().toString() << "\n";
        std::cout << "-------------------------------------------\n";

        // STEP 1.1: SELECT THE INTERFACE WE WANT (WIFI).
        if (dev->getDesc() == InterfaceChoice)
        {
            selectedInterface = dev;
        }
    }

    if (!selectedInterface)
    {
        std::cout << "No network interface found with the description: " << InterfaceChoice << std::endl;
        return 1;
    }

    // FOR CHECKING

    // DNS FULL
    const uint8_t DNSrawBytes[] = {
        0x52, 0x54, 0x00, 0x12, 0x34, 0x56, 0x08, 0x00, 0x27, 0x89, 0xab, 0xcd,
        0x08, 0x00, 0x45, 0x00, 0x00, 0x3c, 0x1a, 0x2b, 0x00, 0x00, 0x64, 0x11,
        0xe2, 0xb4, 0x0a, 0x00, 0x02, 0x0f, 0x08, 0x08, 0x08, 0x08, 0x00, 0x35,
        0xc0, 0x01, 0x00, 0x65, 0x12, 0x34, 0xa1, 0xb2, 0x81, 0x80, 0x00, 0x01,
        0x00, 0x01, 0x00, 0x01, 0x00, 0x01, 0x07, 0x65, 0x78, 0x61, 0x6d, 0x70,
        0x6c, 0x65, 0x03, 0x63, 0x6f, 0x6d, 0x00, 0x00, 0x01, 0x00, 0x01, 0xc0,
        0x0c, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x0e, 0x10, 0x00, 0x04, 0x5d,
        0xb8, 0xd8, 0x22, 0xc0, 0x0c, 0x00, 0x02, 0x00, 0x01, 0x00, 0x01, 0x51,
        0x80, 0x00, 0x13, 0x01, 0x61, 0x04, 0x69, 0x61, 0x6e, 0x61, 0x07, 0x73,
        0x65, 0x72, 0x76, 0x65, 0x72, 0x73, 0x03, 0x6e, 0x65, 0x74, 0x00, 0x00,
        0x29, 0x10, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00};
    int DNSbufferLen = sizeof(DNSrawBytes);

    // ICMP ECHO
    uint8_t icmpEchoPacket[] = {
        // Ethernet Header (14 bytes)
        0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, // Dest MAC
        0x00, 0x11, 0x22, 0x33, 0x44, 0x55, // Src MAC
        0x08, 0x00,                         // EtherType: IPv4 (0x0800)

        // IPv4 Header (20 bytes)
        0x45, 0x00, 0x00, 0x2e, // Version/IHL, TOS, Total Length (46 bytes)
        0x12, 0x34, 0x40, 0x00, // ID, Flags/Fragment Offset
        0x40, 0x01, 0x00, 0x00, // TTL (64), Protocol (1 = ICMP), Checksum
        0xc0, 0xa8, 0x01, 0x0a, // Src IP: 192.168.1.10
        0x08, 0x08, 0x08, 0x08, // Dst IP: 8.8.8.8

        // ICMPv4 Header (8 bytes)
        0x08, 0x00, 0x00, 0x00, // Type (8 = Echo Request), Code (0), Checksum
        0x00, 0x01, 0x00, 0x05, // Identifier (1), Sequence Number (5)

        // Data Payload (18 bytes: "HelloPingTest12345")
        0x48, 0x65, 0x6c, 0x6c, 0x6f, 0x50, 0x69, 0x6e, 0x67,
        0x54, 0x65, 0x73, 0x74, 0x31, 0x32, 0x33, 0x34, 0x35};
    int ICMPEchoBufferLen = sizeof(icmpEchoPacket);

    // ICMP REDIRECT
    uint8_t icmpRedirectPacket[] = {
        // Ethernet Header (14 bytes)
        0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, // Dest MAC
        0x00, 0x11, 0x22, 0x33, 0x44, 0x55, // Src MAC
        0x08, 0x00,                         // EtherType: IPv4

        // IPv4 Header (20 bytes)
        0x45, 0x00, 0x00, 0x38, // Total Length (56 bytes)
        0xab, 0xcd, 0x00, 0x00,
        0x40, 0x01, 0x00, 0x00, // TTL (64), Protocol (1 = ICMP)
        0xc0, 0xa8, 0x01, 0x01, // Src IP: 192.168.1.1
        0xc0, 0xa8, 0x01, 0x0a, // Dst IP: 192.168.1.10

        // ICMPv4 Header (8 bytes)
        0x05, 0x01, 0x00, 0x00, // Type (5 = Redirect), Code (1), Checksum
        0xc0, 0xa8, 0x01, 0xfe, // Gateway IP: 192.168.1.254

        // Data Payload (28 bytes: Encapsulated IPv4 header + 8 bytes)
        0x45, 0x00, 0x00, 0x3c, 0x11, 0x22, 0x00, 0x00,
        0x40, 0x06, 0x00, 0x00, 0xc0, 0xa8, 0x01, 0x0a,
        0x08, 0x08, 0x04, 0x04, 0x30, 0x39, 0x00, 0x50,
        0x00, 0x00, 0x00, 0x01};
    int ICMPRedirectBufferLen = sizeof(icmpRedirectPacket);

    //
    uint8_t vlanIcmpPacket[] = {
        // Ethernet Header (14 bytes)
        0x11, 0x22, 0x33, 0x44, 0x55, 0x66, // Dest MAC
        0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, // Src MAC
        0x81, 0x00,                         // EtherType: 802.1Q VLAN (0x8100)

        // VLAN Header (4 bytes)
        0x60, 0x64, // Priority: 3 (011), DEI: 0, VLAN ID: 100 (0x064)
        0x08, 0x00, // Encapsulated EtherType: IPv4 (0x0800)

        // IPv4 Header (20 bytes)
        0x45, 0x00, 0x00, 0x2a, // Total Length (42 bytes)
        0x00, 0x01, 0x00, 0x00,
        0x40, 0x01, 0x00, 0x00, // TTL (64), Protocol (1 = ICMP)
        0x0a, 0x00, 0x00, 0x01, // Src IP: 10.0.0.1
        0x0a, 0x00, 0x00, 0x02, // Dst IP: 10.0.0.2

        // ICMPv4 Header (8 bytes)
        0x00, 0x00, 0x00, 0x00, // Type (0 = Echo Reply), Code (0), Checksum
        0x00, 0x2a, 0x00, 0x0a, // Identifier (42), Sequence Number (10)

        // Data Payload (14 bytes: "VLAN100PingOk!")
        0x56, 0x4c, 0x41, 0x4e, 0x31, 0x30, 0x30,
        0x50, 0x69, 0x6e, 0x67, 0x4f, 0x6b, 0x21};
    int vlanIcmpPacketBufferLen = sizeof(vlanIcmpPacket);

    uint8_t arpReqPacket[] = {
        // Ethernet Header (14 bytes)
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, // Dest MAC: Broadcast
        0x00, 0x11, 0x22, 0x33, 0x44, 0x55, // Src MAC
        0x08, 0x06,                         // EtherType: ARP (0x0806)

        // ARP Header (28 bytes)
        0x00, 0x01,                         // Hardware Type: Ethernet (1)
        0x08, 0x00,                         // Protocol Type: IPv4 (0x0800)
        0x06,                               // Hardware Address Length: 6
        0x04,                               // Protocol Address Length: 4
        0x00, 0x01,                         // Operation: ARP Request (1)
        0x00, 0x11, 0x22, 0x33, 0x44, 0x55, // Sender MAC: 00:11:22:33:44:55
        0xc0, 0xa8, 0x01, 0x0a,             // Sender IP: 192.168.1.10
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // Target MAC: 00:00:00:00:00:00
        0xc0, 0xa8, 0x01, 0x01              // Target IP: 192.168.1.1
    };
    int arpReqPacketBufferLen = sizeof(arpReqPacket);

    uint8_t tcpSynAckPacket[] = {
        // Ethernet Header (14 bytes)
        0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, // Dest MAC: Client (00:11:22:33:44:55 in reverse? No, client MAC)
        0x00, 0x11, 0x22, 0x33, 0x44, 0x55, // Src MAC: Server/Router
        0x08, 0x00,                         // EtherType: IPv4 (0x0800)

        // IPv4 Header (20 bytes, IHL=5, Total Length=40)
        0x45,                   // Version (4) | IHL (5)
        0x00,                   // DSCP / ECN
        0x00, 0x28,             // Total Length: 40 bytes (20 IP + 20 TCP)
        0x00, 0x02,             // Identification
        0x40, 0x00,             // Flags (DF) | Fragment Offset
        0x40,                   // TTL: 64
        0x06,                   // Protocol: TCP (6)
        0x00, 0x00,             // IP Checksum (placeholder)
        0xc0, 0xa8, 0x01, 0x01, // Src IP: 192.168.1.1
        0xc0, 0xa8, 0x01, 0x0a, // Dst IP: 192.168.1.10

        // TCP Header (20 bytes, Data Offset=5, Flags=SYN+ACK [0x12])
        0xd4, 0x31,             // Src Port: 443
        0xd4, 0x31,             // Dst Port: 54321
        0x00, 0x00, 0x13, 0x88, // Seq Num: 5000
        0x00, 0x00, 0x03, 0xe9, // Ack Num: 1001 (client ISN 1000 + 1)
        0x50,                   // Data Offset: 5 (20 bytes) | Reserved: 0
        0x12,                   // Flags: ACK (0x10) | SYN (0x02) = 0x12
        0x20, 0x00,             // Window Size: 8192
        0x00, 0x00,             // TCP Checksum (placeholder)
        0x00, 0x00              // Urgent Pointer: 0
    };

    int tcpSynAckPacketLen = sizeof(tcpSynAckPacket);

    uint8_t tcpDataPacket[] = {
        // Ethernet Header (14 bytes)
        0x00, 0x11, 0x22, 0x33, 0x44, 0x55, // Dest MAC: Server/Router
        0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, // Src MAC: Client
        0x08, 0x00,                         // EtherType: IPv4 (0x0800)

        // IPv4 Header (20 bytes, IHL=5, Total Length=44)
        0x45,                   // Version (4) | IHL (5)
        0x00,                   // DSCP / ECN
        0x00, 0x2c,             // Total Length: 44 bytes (20 IP + 20 TCP + 4 data)
        0x00, 0x03,             // Identification
        0x40, 0x00,             // Flags (DF) | Fragment Offset
        0x40,                   // TTL: 64
        0x06,                   // Protocol: TCP (6)
        0x00, 0x00,             // IP Checksum (placeholder)
        0xc0, 0xa8, 0x01, 0x0a, // Src IP: 192.168.1.10
        0xc0, 0xa8, 0x01, 0x01, // Dst IP: 192.168.1.1

        // TCP Header (20 bytes, Data Offset=5, Flags=PSH+ACK [0x18])
        0xd4, 0x31,             // Src Port: 54321
        0xd4, 0x31,             // Dst Port: 443
        0x00, 0x00, 0x03, 0xe9, // Seq Num: 1001
        0x00, 0x00, 0x13, 0x89, // Ack Num: 5001 (server ISN 5000 + 1)
        0x50,                   // Data Offset: 5 (20 bytes) | Reserved: 0
        0x18,                   // Flags: ACK (0x10) | PSH (0x08) = 0x18
        0x20, 0x00,             // Window Size: 8192
        0x00, 0x00,             // TCP Checksum (placeholder)
        0x00, 0x00,             // Urgent Pointer: 0

        // TCP Payload (4 bytes)
        0x50, 0x49, 0x4e, 0x47 // ASCII: "PING"
    };
    int tcpDataPacketLen = sizeof(tcpDataPacket);

    timeval timestamp;
    gettimeofday(&timestamp, NULL);

    pcpp::RawPacket testPacket = pcpp::RawPacket(tcpSynAckPacket, tcpSynAckPacketLen, timestamp, false);

    // onPacketArrives(&testPacket, selectedInterface, nullptr);

    // STEP 2: SNIFF ON THE SELECTED INTERFACE.

    selectedInterface->open();
    selectedInterface->startCapture(onPacketArrives, nullptr);

    std::this_thread::sleep_for(std::chrono::seconds(10));

    // STEP 3: STOP CAPTURING AND CLOSE THE INTERFACE.

    selectedInterface->stopCapture();
    selectedInterface->close();
    std::cout << std::endl
              << "Capture stopped successfully!" << std::endl;

    return 0;
}