#include "Layers.h"
#include <sstream>
#include <iostream>
#include <iomanip>
#include <winsock2.h>

#pragma comment(lib, "ws2_32.lib")

// DATA LAYER

DataLayer::DataLayer(const uint8_t *rawData, size_t remainingBytes) : Layer(rawData)
{
    layerName = "Data";
    dataLength = remainingBytes;
    parse();
}

void DataLayer::parse()
{
    data = "";
    dataAscii = "";

    for (size_t i = 0; i < dataLength; ++i)
    {
        uint8_t byte = m_RawData[i];

        // Add the literal number to 'data'
        data += std::to_string(byte);
        if (i < dataLength - 1)
        {
            data += " "; // Add a space between numbers, except after the last one
        }

        // Add the readable character (or '.') to 'dataAscii'
        if (std::isprint(byte))
        {
            dataAscii += static_cast<char>(byte);
        }
        else
        {
            dataAscii += '.';
        }
    }
}

size_t DataLayer::getLayerLength() const
{
    return dataLength;
}

std::string DataLayer::printLayer()
{
    std::ostringstream stream;
    stream << "Data Layer (" << dataLength << " bytes)\n";
    stream << "- Data: " << data << "\n";
    stream << "- Data (ASCII): " << dataAscii << "\n";
    return stream.str();
}

// ETHERNET LAYER

EthernetLayer::EthernetLayer(const uint8_t *rawData) : Layer(rawData)
{
    layerName = "Eth";
    fields = reinterpret_cast<const EthernetFields *>(m_RawData);
    parse();
}

void EthernetLayer::parse()
{
    dstMAC = parseHelper::parseMAC(fields->dstMac);
    srcMAC = parseHelper::parseMAC(fields->srcMac);

    int etherTypeInt = ntohs(fields->etherType);

    EtherType = parseHelper::EtherTypeMap.find(etherTypeInt)->second;
}

size_t EthernetLayer::getLayerLength() const
{
    return sizeof(EthernetFields);
}

std::string EthernetLayer::printLayer()
{
    std::ostringstream stream;
    stream << "Ethernet Layer:\n";
    stream << "- Destination MAC: " << dstMAC << "\n";
    stream << "- Source MAC: " << srcMAC << "\n";
    stream << "- EtherType: " << EtherType << "\n";
    return stream.str();
}

// VLAN LAYER

VLANLayer::VLANLayer(const uint8_t *rawData, std::string protoName) : Layer(rawData)
{
    layerName = protoName;
    fields = reinterpret_cast<const VLANFields *>(m_RawData);
    parse();
}

void VLANLayer::parse()
{
    // TCI (Priority + DEI + VLAN ID)
    // 000. .... .... .... - Priority
    // ...0 .... .... .... - DEI (Drop Eligible Indicator)
    // .... 0000 0000 0000 - VLAN ID
    uint16_t TCI_Nthos = ntohs(fields->tci);

    priority = (TCI_Nthos >> 13) & 0x07; // rolling and masking
    dei = (TCI_Nthos >> 12) & 0x01;
    vlanID = TCI_Nthos & 0x0FFF;

    int etherTypeInt = ntohs(fields->etherType);

    const auto it = parseHelper::EtherTypeMap.find(etherTypeInt);
    if (it == parseHelper::EtherTypeMap.end())
    {
        EtherType = "Unknown";
        return;
    }
    EtherType = it->second;
}

size_t VLANLayer::getLayerLength() const
{
    return sizeof(VLANFields);
}

std::string VLANLayer::printLayer()
{
    std::ostringstream stream;
    stream << layerName << "\n";
    stream << "- Priority: " << priority << "\n";
    stream << "- DEI: " << (dei ? "Eligible" : "Ineligible") << "\n";
    stream << "- VLAN ID: " << vlanID << "\n";
    stream << "- EtherType: " << EtherType << "\n";
    return stream.str();
}

// IPV4 LAYER

IPv4Layer::IPv4Layer(const uint8_t *rawData) : Layer(rawData)
{
    layerName = "IPv4";
    fields = reinterpret_cast<const IPv4Fields *>(m_RawData);
    parse();
}

void IPv4Layer::parse()
{
    // Version + IHL
    // 0000 .... Version
    // .... 0000 IHL
    uint8_t versionBits = fields->verIHL >> 4; // move the upper 4 bits to the lower 4 bits
    uint8_t ihlBits = fields->verIHL & 0x0F;   // mask out the upper 4 bits to get the lower 4 bits
    version = static_cast<int>(versionBits);
    ihl = static_cast<int>(ihlBits) * 4;

    if (ihl < 20)
        throw std::runtime_error("Invalid IPv4 IHL: " + std::to_string(ihl) + " bytes");
    if (ihl > 20)
        ipOptions = true;

    // ToS (DSCP + ECN)
    // 0000 00..  DSCP
    // .... ..00  ECN
    uint8_t dscpBits = fields->DSCP_ECN >> 2;  // move the upper 2 bits to the lower 4 bits
    uint8_t ecnBits = fields->DSCP_ECN & 0x03; // mask out the upper 6 bits to get the lower 2 bits
    int dscpInt = static_cast<int>(dscpBits);
    int ecnInt = static_cast<int>(ecnBits);

    switch (dscpInt)
    {
    case 0:
        DSCP = "Best Effort (BE / Default)";
        break;
    case 46:
        DSCP = "Expedited Forwarding (EF)";
        break;
    case 34:
        DSCP = "Assured Forwarding (AF41)";
        break;
    case 48:
        DSCP = "Class Selector 6 (CS6)";
        break;
    default:
        DSCP = "Unknown DSCP (" + std::to_string(dscpInt) + ")";
        break;
    }

    switch (ecnInt)
    {
    case 0:
        ECN = "Not-ECT";
        break;
    case 1:
        ECN = "ECT(1)";
        break;
    case 2:
        ECN = "ECT(0)";
        break;
    case 3:
        ECN = "CE";
        break;
    }

    len = ntohs(fields->len);
    id = ntohs(fields->id);

    // Flags + Frag offset
    // 0... .... .... .... - Reserved bit
    // .0.. .... .... .... - DF (Don't fragment) bit
    // ..0. .... .... .... - MF (More fragments) bit
    // ...0 0000 0000 0000 - Fragment offset
    uint16_t flags_frgOffestNthos = ntohs(fields->flags_fragOffset);

    uint8_t reservedBit = flags_frgOffestNthos >> 15;
    uint8_t DF = (flags_frgOffestNthos >> 14) & 0x01; // rolling and masking
    uint8_t MF = (flags_frgOffestNthos >> 13) & 0x01;
    uint16_t FragOffsetBits = flags_frgOffestNthos & 0x01FFF;

    flags["Reserved"] = reservedBit;
    flags["Don't fragment (DF)"] = DF;
    flags["More fragments (MF)"] = MF;
    fragOffset = FragOffsetBits;

    ttl = fields->ttl;

    int protocolInt = fields->protocol;

    switch (protocolInt)
    {
    // MAIN
    case 1:
        protocol = "ICMP";
        break;
    case 2:
        protocol = "IGMP";
        break;
    case 6:
        protocol = "TCP";
        break;
    case 17:
        protocol = "UDP";
        break;
    // ENCAPSULATING
    case 4:
        protocol = "IPv4";
        break;
    case 41:
        protocol = "IPv6";
        break;
    case 143:
        protocol = "Ethernet";
        break;
    // SPECIAL
    case 0:
        protocol = "HOPOPT";
        break;
    case 132:
        protocol = "SCTP";
        break;
    default:
        protocol = "Unknown";
        break;
    }

    checksum = ntohs(fields->headerChecksum);

    // IPs
    dstIP = parseHelper::parseIP(fields->dstIP);
    srcIP = parseHelper::parseIP(fields->srcIP);

    // IP OPTIONS
    if (ipOptions)
    {
        optionsLength = ihl - 20;                     // IHL includes the base header length of 20 bytes
        optionsData = m_RawData + sizeof(IPv4Fields); // point to the start of the options data
    }
}

size_t IPv4Layer::getLayerLength() const
{
    return ihl;
}

std::string IPv4Layer::printLayer()
{
    std::ostringstream stream;
    stream << "IPv4 Layer:\n";
    stream << "- Destination IP: " << dstIP << "\n";
    stream << "- Source IP: " << srcIP << "\n";
    stream << "- TTL: " << ttl << "\n";
    stream << "- Transport Protocol: " << protocol << "\n";
    return stream.str();
}

ICMPv4Layer::ICMPv4Layer(const uint8_t *rawData) : Layer(rawData)
{
    layerName = "ICMPv4";
    fields = reinterpret_cast<const ICMPv4Fields *>(m_RawData);
    parse();
}

void ICMPv4Layer::parse()
{
    type = std::to_string(fields->type);
    code = fields->code;
    checksum = ntohs(fields->checksum);

    if (type == "0" || type == "8")
    { // Echo Reply or Echo Request
        uint32_t flippedHeader = ntohl(fields->restOfHeader);
        additionalData["identifier"] = std::to_string(flippedHeader >> 16);
        additionalData["sequenceNumber"] = std::to_string(flippedHeader & 0xFFFF);
    }
    else if (type == "5")
    {
        additionalData["gatewayInternetAddress"] = parseHelper::parseIP(reinterpret_cast<const uint8_t *>(&fields->restOfHeader));
    }
}

size_t ICMPv4Layer::getLayerLength() const
{
    return sizeof(ICMPv4Fields);
}

std::string ICMPv4Layer::printLayer()
{
    std::ostringstream stream;
    stream << "ICMPv4 Layer:\n";
    stream << "- Type: " << type << "\n";
    stream << "- Code: " << code << "\n";
    stream << "- Checksum: " << checksum << "\n";
    for (const auto &[key, value] : additionalData)
    {
        stream << "- " << key << ": " << value << "\n";
    }
    return stream.str();
}

// ARP LAYER
ARPLayer::ARPLayer(const uint8_t *rawData) : Layer(rawData)
{
    layerName = "ARP";
    fields = reinterpret_cast<const ARPFields *>((m_RawData));
    parse();
}

void ARPLayer::parse()
{
    int htype_n = ntohs(fields->Htype);
    int ptype_n = ntohs(fields->Ptype);

    switch (htype_n)
    {
    case 1:
        hType = "Ethernet";
        break;
    default:
        hType = "Unknown Hardware Type (" + std::to_string(htype_n) + ")";
    }

    switch (ptype_n)
    {
    case 0x0800:
        pType = "IPv4";
        break;
    default:
        pType = "Unknown Protocol Type (" + std::to_string(htype_n) + ")";
    }

    hLen = fields->Hlen;
    pLen = fields->Plen;
    int opcode_n = ntohs(fields->opcode);

    switch (opcode_n)
    {
    case 1:
        opcode = "Request";
        break;
    case 2:
        opcode = "Reply";
        break;
    default:
        opcode = "Unknown Opcode (" + std::to_string(opcode_n) + ")";
    }

    if (hType != "Ethernet" || pType != "IPv4")
        throw std::runtime_error("Unkown hType (" + std::to_string(htype_n) + ") or pType (" + std::to_string(ptype_n) + ")");

    // DYNAMIC PARSING
    size_t offset = 8;
    sha = parseHelper::parseMAC(m_RawData + offset);
    offset += hLen;

    spa = parseHelper::parseIP(m_RawData + offset);
    offset += pLen;

    tha = parseHelper::parseMAC(m_RawData + offset);
    offset += hLen;

    tpa = parseHelper::parseIP(m_RawData + offset);
    offset += pLen;
}

size_t ARPLayer::getLayerLength() const
{
    return 8 + hLen * 2 + pLen * 2;
}

std::string ARPLayer::printLayer()
{
    std::ostringstream stream;
    stream << "ARP Layer:\n";
    stream << "- Hardware type: " << hType << "\n";
    stream << "- Protocol type: " << pType << "\n";
    stream << "- Hardware size: " << hLen << "\n";
    stream << "- Protool size: " << pLen << "\n";
    stream << "- Sender MAC address: " << sha << "\n";
    stream << "- Sender IP address: " << spa << "\n";
    stream << "- Target MAC address: " << tha << "\n";
    stream << "- Target IP address: " << tpa << "\n";
    return stream.str();
}

// UDP LAYER

UDPLayer::UDPLayer(const uint8_t *rawData) : Layer(rawData)
{
    layerName = "UDP";
    fields = reinterpret_cast<const UDPFields *>(m_RawData);
    parse();
}

void UDPLayer::parse()
{
    // PORTS
    srcPort = ntohs(fields->srcPort);
    dstPort = ntohs(fields->dstPort);

    length = ntohs(fields->length);
    checksum = ntohs(fields->checkSum);
}

size_t UDPLayer::getLayerLength() const
{
    return sizeof(UDPFields);
}

std::string UDPLayer::printLayer()
{
    std::ostringstream stream;
    stream << "UDP Layer:\n";
    stream << "- Destination PORT: " << dstPort << "\n";
    stream << "- Source PORT: " << srcPort << "\n";
    return stream.str();
}

// TCP LAYER
TCPLayer::TCPLayer(const uint8_t *rawData) : Layer(rawData)
{
    layerName = "TCP";
    fields = reinterpret_cast<const TCPFields *>(m_RawData);
    parse();
}

void TCPLayer::parse()
{
    // PORTS
    srcPort = ntohs(fields->srcPort);
    dstPort = ntohs(fields->dstPort);

    // Numbers
    seqNum = ntohs(fields->seqNum);
    ackNum = ntohs(fields->ackNum);

    len = (fields->headerLen >> 4) * 4;

    if (len < 20)
        throw std::runtime_error("Invalid IPv4 IHL: " + std::to_string(len) + " bytes");
    if (len > 20)
        tcpOptions = true;

    // FLAGS
    flags = "";
    // 0000 0001 - FIN
    // 0000 0010 - SYN
    // 0000 0100 - RST
    // 0000 1000 - PSH
    // 0001 0000 - ACK
    // 0010 0000 - URG

    std::unordered_map<int, std::string> flagmap = {
        {0x01, "FIN"},
        {0x02, "SYN"},
        {0x04, "RST"},
        {0x08, "PSH"},
        {0x10, "ACK"},
        {0x20, "URG"},
        {0x40, "ECE"},
        {0x80, "CWR"}};

    for (auto &[mask, name] : flagmap)
    {
        if (fields->flags & mask)
        {
            if (!flags.empty())
                flags += ", ";
            flags += name;
        }
    }

    checksum = ntohs(fields->checksum);

    urgentPtr = ntohs(fields->urgentPtr);

    if (tcpOptions)
    {
        optionsLength = len - 20;                    // IHL includes the base header length of 20 bytes
        optionsData = m_RawData + sizeof(TCPFields); // point to the start of the options data
    }
}

size_t TCPLayer::getLayerLength() const
{
    return len;
}

std::string TCPLayer::printLayer()
{
    std::ostringstream stream;
    stream << "TCP Layer:\n";
    stream << "- Destination PORT: " << dstPort << "\n";
    stream << "- Source PORT: " << srcPort << "\n";
    stream << "- Sequance Number: " << seqNum << "\n";
    stream << "- Acknowledgment Number: " << ackNum << "\n";
    stream << "- Flags: " << flags << "\n";
    return stream.str();
}

// DNS LAYER

DNSLayer::DNSLayer(const uint8_t *rawData) : Layer(rawData)
{
    layerName = "DNS";
    fields = reinterpret_cast<const DNSHeaderFields *>(m_RawData);
    parse();
}

void DNSLayer::parse()
{
    tID = ntohs(fields->transactionID);

    // flags
    // 0... .... .... .... - QR (Query/Response)
    // .000 0... .... .... - Opcode
    // .... .0.. .... .... - Authoritative Answer (AA)
    // .... ..0. .... .... - Truncation (TC)
    // .... ...0 .... .... - Recursion Desired (RD)
    // .... .... 0... .... - Recursion Available (RA)
    // .... .... .0.. .... - Z (Reserved)
    // .... .... ..0. .... - Answer authentication (AAuth)
    // .... .... ...0 .... - Non-authenticated data (NAdata)
    // .... .... .... 0000 - RCODE (Response Code)

    int QRInt = fields->flags >> 15;
    int opcodeInt = (fields->flags >> 11) & 0x0F;
    int AAInt = (fields->flags >> 10) & 0x01;
    int TCInt = (fields->flags >> 9) & 0x01;
    int RDInt = (fields->flags >> 8) & 0x01;
    int RAInt = (fields->flags >> 7) & 0x01;
    int ZInt = (fields->flags >> 6) & 0x01;
    int AAuthInt = (fields->flags >> 5) & 0x01;
    int NAdataInt = (fields->flags >> 4) & 0x01;
    int RCODEInt = fields->flags & 0x0F;

    flags["QR"] = QRInt ? "RESPONS" : "QUERY";

    switch (opcodeInt)
    {
    case 0:
        flags["Opcode"] = "Standard query (QUERY)";
        break;
    case 2:
        flags["Opcode"] = "Inverse query (IQUERY)";
        break;
    case 3:
        flags["Opcode"] = "Server status (STATUS)";
        break;
    }

    flags["TC"] = TCInt ? "Trucated" : "Not Truncated";
    flags["RD"] = RDInt ? "Recursive query" : "Non-Recursive query";
    flags["Z"] = ZInt ? "Reserved bit set" : "Reserved bit not set";

    if (flags["QR"] == "RESPONSE")
    { // only used in responses
        flags["AA"] = AAInt ? "Authoritative" : "Non-authoritative";
        flags["RA"] = RAInt ? "Recursion available by server" : "Recursion not available by server";
        flags["AAuth"] = AAuthInt ? "Answer authenticated" : "Answer not authenticated";
        flags["NAdata"] = NAdataInt ? "Unacceptable" : "Acceptable";
    }

    questionCount = ntohs(fields->questionCount);
    answerRRs = ntohs(fields->answerRRs);
    authorityRRs = ntohs(fields->authorityRRs);
    additionalRRs = ntohs(fields->additionalRRs);

    // parse questions, answers, authorities, and additionals if needed

    int offset = sizeof(DNSHeaderFields);

    // QUERIES
    if (questionCount > 0)
    {
        for (int i = 0; i < questionCount; i++)
        {
            DNSQuery query(m_RawData, m_RawData + offset);
            queries.push_back(query);
            offset += query.getQueryLength();
        }
    }

    // ANSWERS
    if (answerRRs > 0)
    {
        for (int i = 0; i < answerRRs; i++)
        {
            DNSResourceRecord rr(m_RawData, m_RawData + offset);
            answers.push_back(rr);
            offset += rr.getRecordLength();
        }
    }

    // AUTHORITIES
    if (authorityRRs > 0)
    {
        for (int i = 0; i < authorityRRs; i++)
        {
            DNSResourceRecord rr(m_RawData, m_RawData + offset);
            authorities.push_back(rr);
            offset += rr.getRecordLength();
        }
    }

    // ADDITIONALS
    if (additionalRRs > 0)
    {
        for (int i = 0; i < additionalRRs; i++)
        {
            DNSResourceRecord rr(m_RawData, m_RawData + offset);
            additionals.push_back(rr);
            offset += rr.getRecordLength();
        }
    }
}

size_t DNSLayer::getLayerLength() const
{
    return sizeof(DNSHeaderFields);
}

std::string DNSLayer::printLayer()
{
    std::ostringstream stream;
    stream << "DNS Layer:\n";
    stream << "- Transaction ID: " << tID << "\n";
    stream << "- Questions: " << questionCount << "\n";
    stream << "- Answer RRs: " << answerRRs << "\n";
    stream << "- Authority RRs: " << authorityRRs << "\n";
    stream << "- Additional RRs: " << additionalRRs << "\n\n";

    // Queries
    stream << " -- QUERIES --" << "\n";
    for (int i = 0; i < queries.size(); i++)
    {
        stream << queries[i].printQuestion();
        stream << "\n";
    }

    // Answers
    stream << " -- ANSWERS RRs --" << "\n";
    for (int i = 0; i < answers.size(); i++)
    {
        stream << answers[i].printRecord();
        stream << "\n";
    }

    // Authorities
    stream << " -- AUTHORITIES RRs --" << "\n";
    for (int i = 0; i < authorities.size(); i++)
    {
        stream << authorities[i].printRecord();
        stream << "\n";
    }

    // additionals
    stream << " -- ADDITIONALS RRs --" << "\n";
    for (int i = 0; i < additionals.size(); i++)
    {
        stream << additionals[i].printRecord();
        stream << "\n";
    }

    return stream.str();
}

// DNS QUESTION

DNSQuery::DNSQuery(const uint8_t *msgStart, const uint8_t *queryStart)
{
    size_t offset = 0;
    domainName = parseHelper::parseDomainName(msgStart, queryStart, offset);

    auto tailFields = reinterpret_cast<const DNSQuestionsFields *>(queryStart + offset);
    int qTypeInt = ntohs(tailFields->qType);
    int qClassInt = ntohs(tailFields->qClass);

    qType = parseHelper::DNStranslateType(qTypeInt);
    qClass = parseHelper::DNStranslateClass(qClassInt);

    queryLength = offset + sizeof(DNSQuestionsFields);
}

std::string DNSQuery::printQuestion()
{
    std::ostringstream stream;
    stream << "-- Domain Name: " << domainName << "\n";
    stream << "-- Query Type: " << qType << "\n";
    stream << "-- Query Class: " << qClass << "\n";
    return stream.str();
}

size_t DNSQuery::getQueryLength() const { return queryLength; }

// DNS RESOURCE RECORD

DNSResourceRecord::DNSResourceRecord(const uint8_t *msgStart, const uint8_t *recordStart)
{
    size_t offset = 0;

    // Pass msgStart so 0xC0 pointers jump relative to the DNS header, not the record
    name = parseHelper::parseDomainName(msgStart, recordStart, offset);

    auto tailFields = reinterpret_cast<const DNSResourceRecordFields *>(recordStart + offset);
    int rTypeInt = ntohs(tailFields->rType);
    int rClassInt = ntohs(tailFields->rClass);

    rType = parseHelper::DNStranslateType(rTypeInt);

    if (rType == "OPT")
    {
        // rClass field actually holds the UDP payload size for OPT records
        rClass = "UDP Payload Size (" + std::to_string(rClassInt) + ")";
    }
    else
    {
        rClass = parseHelper::DNStranslateClass(rClassInt);
    }

    ttl = ntohl(tailFields->ttl);
    rdLength = ntohs(tailFields->dataLength);

    offset += sizeof(DNSResourceRecordFields);

    const uint8_t *rdataStart = recordStart + offset;

    // RDATA parsing
    if (rType == "A" && rdLength == 4)
    {
        rData = parseHelper::parseIP(rdataStart);
    }
    else if (rType == "NS")
    {
        size_t rdataOffset = 0;
        // NS RDATA is also a domain name, use msgStart for compression here too!
        rData = parseHelper::parseDomainName(msgStart, rdataStart, rdataOffset);
    }
    else
    {
        rData.assign(reinterpret_cast<const char *>(rdataStart), rdLength);
    }

    offset += rdLength;
    rrLength = offset; // total length of the resource record
}

std::string DNSResourceRecord::printRecord()
{
    std::ostringstream stream;
    stream << "-- Name: " << (name.empty() ? "<ROOT> (None)" : name) << "\n";
    stream << "-- RR Type: " << rType << "\n";
    stream << "-- RR Class: " << rClass << "\n";
    stream << "-- TTL: " << ttl << "\n";
    stream << "-- RDATA: " << rData << "\n";
    return stream.str();
}

size_t DNSResourceRecord::getRecordLength() const
{
    return rrLength;
}

// PARSE HELPER

std::string parseHelper::parseIP(const uint8_t *ipStart)
{
    std::ostringstream stream;
    for (int i = 0; i < 4; ++i)
    {
        stream << static_cast<int>(ipStart[i]);
        if (i < 3)
        {
            stream << ".";
        }
    }
    return stream.str();
}

std::string parseHelper::parseMAC(const uint8_t *macStart)
{
    std::ostringstream stream;
    for (int i = 0; i < 6; ++i)
    {
        stream << std::hex
               << std::setfill('0')
               << std::setw(2)
               << static_cast<int>(macStart[i]);
        if (i < 5)
            stream << ":";
    }
    return stream.str();
}

std::string parseHelper::DNStranslateType(int type)
{
    switch (type)
    {
    case 1:
        return "A";
    case 2:
        return "NS";
    case 5:
        return "CNAME";
    case 6:
        return "SOA";
    case 12:
        return "PTR";
    case 15:
        return "MX";
    case 16:
        return "TXT";
    case 28:
        return "AAAA";
    case 33:
        return "SRV";
    case 41:
        return "OPT";
    case 252:
        return "AXFR";
    case 257:
        return "CAA";
    case 255:
        return "*";
    default:
        return "Unknown Type (" + std::to_string(type) + ")";
    }
}

std::string parseHelper::DNStranslateClass(int cls)
{
    switch (cls)
    {
    case 1:
        return "IN";
    case 2:
        return "CS";
    case 3:
        return "CH";
    case 4:
        return "HS";
    case 255:
        return "*";
    default:
        return "Unknown Class (" + std::to_string(cls) + ")";
    }
}

std::string parseHelper::parseDomainName(const uint8_t *msgStart, const uint8_t *basePtr, size_t &offset)
{
    std::string name = "";
    const uint8_t *p = basePtr + offset;
    bool jumped = false;
    size_t bytesConsumed = 0;

    while (true)
    {
        if (*p == 0x00)
        {
            if (!jumped)
                bytesConsumed++;
            p++;
            break;
        }

        // Check for DNS compression pointer (0xC0)
        if ((*p & 0xC0) == 0xC0)
        {
            if (!jumped)
                bytesConsumed += 2;
            uint16_t pointer = ntohs(*reinterpret_cast<const uint16_t *>(p)) & 0x3FFF;
            p = msgStart + pointer; // Jump absolute from the very start of the DNS message!
            jumped = true;
            continue;
        }

        uint8_t labelLength = *p;
        if (!jumped)
            bytesConsumed += 1 + labelLength;
        p++;

        if (!name.empty())
        {
            name += ".";
        }

        for (uint8_t i = 0; i < labelLength; ++i)
        {
            name += static_cast<char>(*p);
            p++;
        }
    }

    offset += bytesConsumed;
    return name;
}