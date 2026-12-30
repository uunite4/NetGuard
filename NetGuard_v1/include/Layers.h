#pragma once
#include <string>
#include <cstdint>
#include <unordered_map>
#include "ProtocolFields.h"

class parseHelper
{
public:
    static std::string parseMAC(const uint8_t *macStart);
    static std::string parseIP(const uint8_t *ipStart);

    static std::string parseDomainName(const uint8_t *msgStart, const uint8_t *basePtr, size_t &offset);

    static std::string DNStranslateType(int type);
    static std::string DNStranslateClass(int cls);

    inline static std::unordered_map<int, std::string> EtherTypeMap = {
        {0x0800, "IPv4"},
        {0x0806, "ARP"},
        {0x86DD, "IPv6"},
        {0x8100, "802.1Q VLAN"},
        {0x88a8, "802.1ad"}};
};

class Layer
{
protected:
    const uint8_t *m_RawData;

public:
    Layer(const uint8_t *rawData) : m_RawData(rawData) {}
    virtual ~Layer() = default;
    virtual void parse() = 0;
    virtual size_t getLayerLength() const = 0;
    virtual std::string printLayer() = 0;

    std::string layerName;

    // fields we need (not for everyone, just to bypass the error)
    std::string protocol;
    int dstPort;
    int srcPort;
};

class DataLayer : public Layer
{
public:
    std::string data;
    std::string dataAscii;
    size_t dataLength;

    DataLayer(const uint8_t *rawData, size_t remainingBytes);
    void parse() override;
    size_t getLayerLength() const override;
    std::string printLayer() override;
};

class EthernetLayer : public Layer
{
private:
    const EthernetFields *fields;

public:
    // fields
    std::string dstMAC;
    std::string srcMAC;
    std::string EtherType;

    EthernetLayer(const uint8_t *rawData);
    void parse() override;
    size_t getLayerLength() const override;
    std::string printLayer() override;
};

class VLANLayer : public Layer
{
private:
    const VLANFields *fields;

public:
    // fields
    int priority;
    bool dei;
    int vlanID;
    std::string EtherType;

    std::string VLANprotocolName; // New field to store the protocol name based on the last EtherType

    VLANLayer(const uint8_t *rawData, std::string protoName);
    void parse() override;
    size_t getLayerLength() const override;
    std::string printLayer() override;
};

class IPv4Layer : public Layer
{
private:
    const IPv4Fields *fields;

public:
    // fields
    int version;
    size_t ihl; // in bytes
    std::string DSCP;
    std::string ECN;
    size_t len;
    int id;
    std::unordered_map<std::string, bool> flags;
    size_t fragOffset;
    int ttl;
    // std::string protocol; - WE ALREADY HAVE THAT IN LAYER
    size_t checksum;
    std::string srcIP;
    std::string dstIP;

    bool ipOptions;
    size_t optionsLength;       // in bytes
    const uint8_t *optionsData; // Pointer to the options data, if present

    IPv4Layer(const uint8_t *rawData);
    void parse() override;
    size_t getLayerLength() const override;
    std::string printLayer() override;
};

class ICMPv4Layer : public Layer
{
private:
    const ICMPv4Fields *fields;

public:
    // fields
    std::string type;
    int code;
    size_t checksum;

    std::unordered_map<std::string, std::string> additionalData; // Vector to hold additional data based on type and code

    ICMPv4Layer(const uint8_t *rawData);
    void parse() override;
    size_t getLayerLength() const override;
    std::string printLayer() override;
};

class ARPLayer : public Layer
{
private:
    const ARPFields *fields;

public:
    std::string hType;
    std::string pType;
    size_t hLen;
    size_t pLen;
    std::string opcode;

    std::string sha;
    std::string spa;
    std::string tha;
    std::string tpa;

    ARPLayer(const uint8_t *rawData);
    void parse() override;
    size_t getLayerLength() const override;
    std::string printLayer() override;
};

class UDPLayer : public Layer
{
private:
    const UDPFields *fields;

public:
    // fields
    //  int srcPort; - WE ALREADY HAVE THAT IN LAYER
    //  int dstPort; - WE ALREADY HAVE THAT IN LAYER
    size_t length;
    size_t checksum;

    UDPLayer(const uint8_t *rawData);
    void parse() override;
    size_t getLayerLength() const override;
    std::string printLayer() override;
};

class TCPLayer : public Layer
{
private:
    const TCPFields *fields;

public:
    // fields
    //   int srcPort; - WE ALREADY HAVE THAT IN LAYER
    //   int dstPort; - WE ALREADY HAVE THAT IN LAYER
    int seqNum;
    int ackNum;
    int len;
    std::string flags;
    int windowSize;
    int checksum;
    int urgentPtr;

    bool tcpOptions;
    size_t optionsLength;       // in bytes
    const uint8_t *optionsData; // Pointer to the options data, if present

    TCPLayer(const uint8_t *rawData);
    void parse() override;
    size_t getLayerLength() const override;
    std::string printLayer() override;
};

class DNSQuery;          // Forward declaration for DNSQuery class
class DNSResourceRecord; // Forward declaration for DNSResourceRecord class

class DNSLayer : public Layer
{
private:
    const DNSHeaderFields *fields;

public:
    // fields
    int tID;
    std::unordered_map<std::string, std::string> flags;
    int questionCount;
    int answerRRs;
    int authorityRRs;
    int additionalRRs;

    std::vector<DNSQuery> queries;
    std::vector<DNSResourceRecord> answers;
    std::vector<DNSResourceRecord> authorities;
    std::vector<DNSResourceRecord> additionals;

    DNSLayer(const uint8_t *rawData);
    void parse() override;
    size_t getLayerLength() const override;
    std::string printLayer() override;
};

class DNSQuery
{
private:
    const uint8_t *m_RawData;

public:
    std::string domainName;
    std::string qType;
    std::string qClass;
    size_t queryLength;

    DNSQuery(const uint8_t *msgStart, const uint8_t *queryStart);
    std::string printQuestion();
    size_t getQueryLength() const;
};

class DNSResourceRecord
{
private:
    const uint8_t *m_RawData;

public:
    std::string name;
    std::string rType;
    std::string rClass;
    size_t ttl;
    size_t rdLength;
    std::string rData; // This will be a string representation of the data, could be an IP address, domain name, etc.

    size_t rrLength; // Total length of the resource record

    DNSResourceRecord(const uint8_t *msgStart, const uint8_t *recordStart);
    std::string printRecord();
    size_t getRecordLength() const;
};
