#pragma once

#include <unordered_map>
#include <string>
#include <memory>
#include <functional>
#include "Layers.h"

using LayerFactory = std::function<std::unique_ptr<Layer>(const uint8_t *)>;

class ParsedPacket
{
public:
	const uint8_t *m_RawData;
	std::vector<std::unique_ptr<Layer>> layers;
	std::vector<double> protocolLayers;
	size_t m_PacketSize;

	bool successful;

	ParsedPacket(const uint8_t *rawData, size_t packetSize);

	void printRaw();
	void printPacket();
	void shorthandPacket();

private:
	void parse();
	int correctPort(int p1, int p2);

	std::unordered_map<std::string, LayerFactory> netMap;
	std::unordered_map<std::string, LayerFactory> halfNetMap;
	std::unordered_map<std::string, LayerFactory> transportMap;
	std::unordered_map<int, LayerFactory> appMap;
};