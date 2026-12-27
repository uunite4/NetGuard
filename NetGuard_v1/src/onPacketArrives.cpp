#include "pcapplusplus/PcapLiveDeviceList.h"
#include "pcapplusplus/RawPacket.h"
#include <iostream>

#include "ParsedPacket.h"

// Callback function triggered for EVERY captured packet
void onPacketArrives(pcpp::RawPacket *rawPacket, pcpp::PcapLiveDevice *dev, void *cookie)
{

    const uint8_t *rawDataPointer = rawPacket->getRawData(); // this is a pointer to the first byte of the raw packet.
    const size_t packetLength = rawPacket->getRawDataLen();  // the size of the raw packet in bytes.

    // PRINTING OUT RAW BYTES

    // for (int i = 0; i < packetLength; ++i) {
    //     // Print each byte in hex format
    //     std::cout << std::hex << (int)rawDataPointer[i] << " ";
    // }

    std::cout << "\n\n";

    // parse
    ParsedPacket parsedPacket(rawDataPointer, packetLength);
    parsedPacket.printRaw();
    std::cout << std::endl;
    parsedPacket.shorthandPacket();
    std::cout << std::endl;
}