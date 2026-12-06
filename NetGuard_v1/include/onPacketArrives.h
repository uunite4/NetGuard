#pragma once

#include "pcapplusplus/PcapLiveDeviceList.h"
#include "pcapplusplus/RawPacket.h"

void onPacketArrives(pcpp::RawPacket* rawPacket, pcpp::PcapLiveDevice* dev, void* cookie);