#pragma once
#include <cstdint>

// Tightly pack structs to match raw packet byte alignment
#pragma pack(push, 1)

struct EthernetFields
{
    uint8_t dstMac[6];
    uint8_t srcMac[6];
    uint16_t etherType;
};

struct VLANFields
{
    uint16_t tci;       // Tag Control Information (contains priority, DEI, and VLAN ID)
    uint16_t etherType; // EtherType for the encapsulated protocol (e.g., IPv4, IPv6)
};

struct IPv4Fields
{
    uint8_t verIHL;
    uint8_t DSCP_ECN;
    uint16_t len;
    uint16_t id;
    uint16_t flags_fragOffset;
    uint8_t ttl;
    uint8_t protocol;
    uint16_t headerChecksum;
    uint8_t srcIP[4];
    uint8_t dstIP[4];
};

struct ICMPv4Fields
{
    uint8_t type;
    uint8_t code;
    uint16_t checksum;
    uint32_t restOfHeader; // This field can vary based on the ICMP type and code
};

struct ARPFields
{
    uint16_t Htype;
    uint16_t Ptype;
    uint8_t Hlen;
    uint8_t Plen;
    uint16_t opcode;
    // REST OF THE HEADER IS DYNAMIC
};

struct UDPFields
{
    uint16_t srcPort;
    uint16_t dstPort;
    uint16_t length;
    uint16_t checkSum;
};

struct TCPFields
{
    uint16_t srcPort;
    uint16_t dstPort;
    uint32_t seqNum;
    uint32_t ackNum;
    uint8_t headerLen; // read only upper 4 bits
    uint8_t flags;     // lower 6 bits
    uint16_t winSize;
    uint16_t checksum;
    uint16_t urgentPtr;
};

struct DNSHeaderFields
{
    uint16_t transactionID;
    uint16_t flags;
    uint16_t questionCount;
    uint16_t answerRRs;
    uint16_t authorityRRs;
    uint16_t additionalRRs;
};

struct DNSQuestionsFields
{
    // The domain will not be included in the strust, we map and parse it dynamically.
    uint16_t qType;
    uint16_t qClass;
};

struct DNSResourceRecordFields
{
    // The domain will not be included in the strust, we map and parse it dynamically.
    uint16_t rType;
    uint16_t rClass;
    uint32_t ttl;
    uint16_t dataLength;
    // The data will not be included in the strust, we map and parse it dynamically.
};

#pragma pack(pop)