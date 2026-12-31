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

    // STEP 2: SNIFF ON THE SELECTED INTERFACE.

    selectedInterface->open();
    selectedInterface->startCapture(onPacketArrives, nullptr);

    std::this_thread::sleep_for(std::chrono::seconds(15));

    // STEP 3: STOP CAPTURING AND CLOSE THE INTERFACE.

    selectedInterface->stopCapture();
    selectedInterface->close();
    std::cout << std::endl
              << "Capture stopped successfully!" << std::endl;

    return 0;
}