#include "ledgerase/capability.hpp"

#include "platform/linux/linux.hpp"

namespace ledgerase {

// Compatibility wrappers for the public capability API that still speaks in
// native descriptors. New code uses platform::Device instead.
Result<int> CapabilityDetector::openDevice(const std::string& devicePath,
                                           bool readOnly) {
    return platform::linux::openDevice(devicePath, readOnly);
}

void CapabilityDetector::closeDevice(int fd) {
    platform::linux::closeDevice(fd);
}

Result<platform::NvmeIdentifyController> nvmeIdentifyController(int fd) {
    return platform::linux::nvmeIdentifyController(fd);
}

Result<platform::NvmeIdentifyNamespace> nvmeIdentifyNamespace(int fd,
                                                               uint32_t nsid) {
    return platform::linux::nvmeIdentifyNamespace(fd, nsid);
}

Result<platform::NvmeSanitizeCapabilities> nvmeGetSanitizeCapabilities(int fd) {
    return platform::linux::nvmeGetSanitizeCapabilities(fd);
}

Result<std::vector<uint8_t>> nvmeGetSupportedSanitizeActions(int fd) {
    return platform::linux::nvmeGetSupportedSanitizeActions(fd);
}

} // namespace ledgerase
