#include "ParsedPacket.h"

#include <vector>
#include <memory>
#include <iostream>
#include "Layers.h"

ParsedPacket::ParsedPacket(const uint8_t *rawData, size_t packetSize)
{
	m_RawData = rawData;
	m_PacketSize = packetSize;

	// halfNetMap
	halfNetMap["ICMP"] = [](const uint8_t *data)
	{
		return std::make_unique<ICMPv4Layer>(data);
	};

	// netMap
	netMap["IPv4"] = [](const uint8_t *data)
	{
		return std::make_unique<IPv4Layer>(data);
	};
	netMap["ARP"] = [](const uint8_t *data)
	{
		return std::make_unique<ARPLayer>(data);
	};

	// transportMap
	transportMap["UDP"] = [](const uint8_t *data)
	{
		return std::make_unique<UDPLayer>(data);
	};

	// applicationMap
	appMap[53] = [](const uint8_t *data)
	{
		return std::make_unique<DNSLayer>(data);
	};

	parse();
}

void ParsedPacket::parse()
{
	size_t currentOffset = 0;
	std::string nextProtocol = "";
	bool arpstop = false;

	// 1. Ethernet Layer
	// We know that Ethernet is 14 bytes, so we just send that in.
	auto ethLayer = std::make_unique<EthernetLayer>(m_RawData + currentOffset);
	currentOffset += ethLayer->getLayerLength();

	nextProtocol = ethLayer->EtherType;
	layers.push_back(std::move(ethLayer));

	protocolLayers.push_back(2); // Ethernet Layer is 2

	std::cout << "ETH COMPELETE" << std::endl;

	// 1.5. VLAN Loop (Layer 2.5)
	while (nextProtocol == "802.1Q VLAN" || nextProtocol == "QinQ VLAN")
	{
		std::cout << "VLANS IDENTIFIED" << std::endl;

		auto vlanLayer = std::make_unique<VLANLayer>(m_RawData + currentOffset, nextProtocol);
		currentOffset += vlanLayer->getLayerLength();

		nextProtocol = vlanLayer->EtherType;
		layers.push_back(std::move(vlanLayer));

		protocolLayers.push_back(2.5); // VLAN Layer is 2.5
	}

	std::cout << "VLANS COMPELETE" << std::endl;

	// 2. Network Layer
	if (nextProtocol == "ARP")
		arpstop = true;

	auto netLayer = netMap.at(nextProtocol)(m_RawData + currentOffset);
	currentOffset += netLayer->getLayerLength();

	if (arpstop)
	{
		layers.push_back(std::move(netLayer));
		protocolLayers.push_back(3); // Network Layer is 3
		return;
	}

	nextProtocol = netLayer->protocol;
	layers.push_back(std::move(netLayer));

	protocolLayers.push_back(3); // Network Layer is 3

	std::cout << "IP COMPELETE" << std::endl;

	// 2.5 ICMP & ARP & Encapsulated IP (Layer 3.5)

	if (nextProtocol == "ICMP" || nextProtocol == "IGMP")
	{
		std::cout << "3.5 IDENTIFIED" << std::endl;

		auto halfNetLayer = halfNetMap.at(nextProtocol)(m_RawData + currentOffset);
		currentOffset += halfNetLayer->getLayerLength();
		layers.push_back(std::move(halfNetLayer));

		protocolLayers.push_back(3.5); // This Layer is 3.5

		if (m_RawData + currentOffset < m_RawData + m_PacketSize)
		{
			size_t remainingBytes = m_PacketSize - currentOffset;
			auto dataLayer = std::make_unique<DataLayer>(m_RawData + currentOffset, remainingBytes);
			layers.push_back(std::move(dataLayer));

			protocolLayers.push_back(0); // Data Layer is 0
		}
		return;
	}

	// 3. Transport Layer
	auto transportLayer = transportMap.at(nextProtocol)(m_RawData + currentOffset);
	currentOffset += transportLayer->getLayerLength();

	int appPort1 = transportLayer->dstPort;
	int appPort2 = transportLayer->srcPort;
	layers.push_back(std::move(transportLayer));

	int appPort = correctPort(appPort1, appPort2);
	std::cout << appPort << std::endl;

	protocolLayers.push_back(4); // Transport Layer is 4

	if (appPort == -1)
	{
		// No dedicated port, probably just raw data
		size_t remainingBytes = m_PacketSize - currentOffset;
		auto dataLayer = std::make_unique<DataLayer>(m_RawData + currentOffset, remainingBytes);
		layers.push_back(std::move(dataLayer));

		protocolLayers.push_back(0); // Data Layer is 0

		return;
	}

	// 4. Application Layer
	auto appLayer = appMap.at(appPort)(m_RawData + currentOffset);
	currentOffset += appLayer->getLayerLength();

	layers.push_back(std::move(appLayer));

	protocolLayers.push_back(5); // Application Layer is 5
}

// PRINTS
void ParsedPacket::printRaw()
{
	for (int i = 0; i < m_PacketSize; ++i)
	{
		// Print each byte in hex format
		std::cout << std::hex << (int)m_RawData[i] << " ";
	}
}

void ParsedPacket::printPacket()
{
	std::cout << "-- PACKET --" << std::endl;
	for (const auto &layer : layers)
	{
		std::cout << layer->printLayer() << std::endl;
	}
}

void ParsedPacket::shorthandPacket()
{
	for (int i = 0; i < layers.size(); i++)
	{
		std::cout << layers[i]->layerName;

		if (i < layers.size() - 1)
		{
			std::cout << " -> ";
		}
	}
}

int ParsedPacket::correctPort(int p1, int p2)
{
	if (p1 >= 0 && p1 <= 1023)
	{
		return p1;
	}
	else if (p2 >= 0 && p2 <= 1023)
	{
		return p2;
	}
	else
	{
		return -1;
	}
}