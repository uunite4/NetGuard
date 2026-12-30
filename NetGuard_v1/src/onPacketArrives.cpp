#include "pcapplusplus/PcapLiveDeviceList.h"
#include "pcapplusplus/RawPacket.h"
#include <iostream>

#include "pcapplusplus/Packet.h"

#include "ParsedPacket.h"

void printPacket(pcpp::Packet *pkt);
std::string protocolToString(pcpp::ProtocolType proto);

// Callback function triggered for EVERY captured packet
void onPacketArrives(pcpp::RawPacket *rawPacket, pcpp::PcapLiveDevice *dev, void *cookie)
{

    const uint8_t *rawDataPointer = rawPacket->getRawData(); // this is a pointer to the first byte of the raw packet.
    const size_t packetLength = rawPacket->getRawDataLen();  // the size of the raw packet in bytes.

    // MIXED PARSER
    ParsedPacket parsedPacket(rawDataPointer, packetLength);

    if (parsedPacket.successful)
    {
        parsedPacket.shorthandPacket();
        std::cout << std::endl;
    }
    else
    {
        pcpp::Packet parsedPacket(rawPacket);
        printPacket(&parsedPacket);
    }

    // PRINTING OUT RAW BYTES

    // for (int i = 0; i < packetLength; ++i)
    // {
    //     // Print each byte in hex format
    //     std::cout << std::hex << (int)rawDataPointer[i] << " ";
    // }

    // std::cout << "\n";

    // PRINT PROTOCOLS
    // pcpp::Packet parsedPacket(rawPacket);
    // printPacket(&parsedPacket);

    // parse
    // ParsedPacket parsedPacket(rawDataPointer, packetLength);
    // parsedPacket.printRaw();
    // std::cout << std::endl;
    // parsedPacket.printPacket();
    // std::cout << std::endl;
}

void printPacket(pcpp::Packet *pkt)
{
    if (pkt == nullptr)
        return;

    std::cout << "[ PCAP ] : ";
    for (pcpp::Layer *curLayer = pkt->getFirstLayer(); curLayer != nullptr; curLayer = curLayer->getNextLayer())
    {
        pcpp::ProtocolType proto = curLayer->getProtocol();
        std::cout << protocolToString(proto);

        if (curLayer->getNextLayer() != nullptr)
        {
            std::cout << " -> ";
        }
    }
    std::cout << '\n';
}

std::string protocolToString(pcpp::ProtocolType proto)
{
    switch (proto)
    {
    case pcpp::Ethernet:
        return "Ethernet";
    case pcpp::EthernetDot3:
        return "Ethernet 802.3";
    case pcpp::IPv4:
        return "IPv4";
    case pcpp::IPv6:
        return "IPv6";
    case pcpp::TCP:
        return "TCP";
    case pcpp::UDP:
        return "UDP";
    case pcpp::ICMP:
        return "ICMP";
    case pcpp::ICMPv6:
        return "ICMPv6";
    case pcpp::ARP:
        return "ARP";
    case pcpp::VLAN:
        return "VLAN";
    case pcpp::DNS:
        return "DNS";
    case pcpp::DHCP:
        return "DHCP";
    case pcpp::DHCPv6:
        return "DHCPv6";
    case pcpp::HTTPRequest:
        return "HTTP Request";
    case pcpp::HTTPResponse:
        return "HTTP Response";
    case pcpp::SSL:
        return "SSL/TLS";
    case pcpp::SSH:
        return "SSH";
    case pcpp::NTP:
        return "NTP";
    case pcpp::FTPControl:
        return "FTP Control";
    case pcpp::FTPData:
        return "FTP Data";
    case pcpp::SMTP:
        return "SMTP";
    case pcpp::GenericPayload:
        return "Payload";
    default:
        return "Unknown (" + std::to_string(proto) + ")";
    }
}