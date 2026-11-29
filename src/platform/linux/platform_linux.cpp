#include "platform/linux/linux.hpp"

#include <cerrno>
#include <cstring>
#include <fcntl.h>
#include <limits>
#include <pwd.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <unistd.h>
#include <utility>

namespace ledgerase::platform {

namespace {

SanitizerError ioFailure(const std::string& what, int error) {
    if (error == EAGAIN || error == EWOULDBLOCK || error == EBUSY) {
        return SanitizerError(
            ErrorCode::DEVICE_BUSY,
            what + ": " + std::to_string(error) + ": " + std::strerror(error));
    }
    return SanitizerError::fromErrno(
        error, what + ": " + std::to_string(error) + ": " + std::strerror(error));
}

bool offsetFits(uint64_t offset) {
    return offset <= static_cast<uint64_t>(std::numeric_limits<off_t>::max());
}

FileStatus statusFromStat(const struct stat& st, bool exists) {
    FileStatus status;
    status.exists = exists;
    status.regularFile = S_ISREG(st.st_mode);
    status.directory = S_ISDIR(st.st_mode);
    status.blockDevice = S_ISBLK(st.st_mode);
    status.characterDevice = S_ISCHR(st.st_mode);
    status.symbolicLink = S_ISLNK(st.st_mode);
    status.size = static_cast<uint64_t>(st.st_size);
    status.deviceNumber = static_cast<uint64_t>(st.st_dev);
    status.inodeNumber = static_cast<uint64_t>(st.st_ino);
    status.linkCount = static_cast<uint32_t>(st.st_nlink);
    status.ownerUid = static_cast<uint32_t>(st.st_uid);
    status.mode = static_cast<uint32_t>(st.st_mode);
    return status;
}

} // namespace

struct File::Impl {
    int fd = -1;

    ~Impl() {
        if (fd >= 0) {
            ::close(fd);
        }
    }
};

File::File() : impl_(std::make_unique<Impl>()) {}
File::~File() = default;
File::File(File&&) noexcept = default;
File& File::operator=(File&&) noexcept = default;

Result<File> File::open(const std::string& path, bool readOnly, bool noFollow) {
    int flags = readOnly ? O_RDONLY : O_RDWR;
    flags |= O_CLOEXEC;
    if (noFollow) {
        flags |= O_NOFOLLOW;
    }
    const int fd = ::open(path.c_str(), flags);
    if (fd < 0) {
        return Result<File>::err(
            ioFailure("Cannot open " + path, errno));
    }
    File file;
    file.impl_->fd = fd;
    return Result<File>::ok(std::move(file));
}

Result<File> File::createExclusive(const std::string& path, uint32_t mode) {
    const int fd = ::open(path.c_str(),
                          O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC,
                          static_cast<mode_t>(mode));
    if (fd < 0) {
        return Result<File>::err(
            ioFailure("Cannot create " + path, errno));
    }
    File file;
    file.impl_->fd = fd;
    return Result<File>::ok(std::move(file));
}

Result<File> File::openDirectory(const std::string& path) {
    const int fd = ::open(path.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (fd < 0) {
        return Result<File>::err(
            ioFailure("Cannot open directory " + path, errno));
    }
    File file;
    file.impl_->fd = fd;
    return Result<File>::ok(std::move(file));
}

bool File::isOpen() const noexcept {
    return impl_ && impl_->fd >= 0;
}

void File::close() noexcept {
    if (!impl_ || impl_->fd < 0) {
        return;
    }
    ::close(impl_->fd);
    impl_->fd = -1;
}

Result<size_t> File::read(void* out, size_t length) {
    if (!isOpen()) {
        return Result<size_t>::err(ErrorCode::INVALID_ARGUMENT,
                                   "The file is not open");
    }
    for (;;) {
        const ssize_t got = ::read(impl_->fd, out, length);
        if (got < 0) {
            if (errno == EINTR) continue;
            return Result<size_t>::err(ioFailure("Read failed", errno));
        }
        return Result<size_t>::ok(static_cast<size_t>(got));
    }
}

Result<size_t> File::readAt(uint64_t offset, void* out, size_t length) {
    if (!isOpen()) {
        return Result<size_t>::err(ErrorCode::INVALID_ARGUMENT,
                                   "The file is not open");
    }
    if (!offsetFits(offset)) {
        return Result<size_t>::err(ErrorCode::INVALID_ARGUMENT,
                                   "Read offset is outside the supported range");
    }
    for (;;) {
        const ssize_t got = ::pread(impl_->fd, out, length,
                                    static_cast<off_t>(offset));
        if (got < 0) {
            if (errno == EINTR) continue;
            return Result<size_t>::err(ioFailure("Read failed", errno));
        }
        return Result<size_t>::ok(static_cast<size_t>(got));
    }
}

Result<size_t> File::write(const void* data, size_t length) {
    if (!isOpen()) {
        return Result<size_t>::err(ErrorCode::INVALID_ARGUMENT,
                                   "The file is not open");
    }
    for (;;) {
        const ssize_t put = ::write(impl_->fd, data, length);
        if (put < 0) {
            if (errno == EINTR) continue;
            return Result<size_t>::err(ioFailure("Write failed", errno));
        }
        return Result<size_t>::ok(static_cast<size_t>(put));
    }
}

Result<size_t> File::writeAt(uint64_t offset, const void* data, size_t length) {
    if (!isOpen()) {
        return Result<size_t>::err(ErrorCode::INVALID_ARGUMENT,
                                   "The file is not open");
    }
    if (!offsetFits(offset)) {
        return Result<size_t>::err(ErrorCode::INVALID_ARGUMENT,
                                   "Write offset is outside the supported range");
    }
    for (;;) {
        const ssize_t put = ::pwrite(impl_->fd, data, length,
                                     static_cast<off_t>(offset));
        if (put < 0) {
            if (errno == EINTR) continue;
            return Result<size_t>::err(ioFailure("Write failed", errno));
        }
        return Result<size_t>::ok(static_cast<size_t>(put));
    }
}

Result<void> File::seek(uint64_t offset) {
    if (!isOpen()) {
        return Result<void>::err(ErrorCode::INVALID_ARGUMENT,
                                 "The file is not open");
    }
    if (!offsetFits(offset)) {
        return Result<void>::err(ErrorCode::INVALID_ARGUMENT,
                                 "Seek offset is outside the supported range");
    }
    if (::lseek(impl_->fd, static_cast<off_t>(offset), SEEK_SET) < 0) {
        return Result<void>::err(ioFailure("Seek failed", errno));
    }
    return Result<void>::success();
}

Result<void> File::sync() {
    if (!isOpen()) {
        return Result<void>::err(ErrorCode::INVALID_ARGUMENT,
                                 "The file is not open");
    }
    if (::fsync(impl_->fd) < 0) {
        return Result<void>::err(ioFailure("Flush failed", errno));
    }
    return Result<void>::success();
}

Result<FileStatus> File::status() const {
    if (!isOpen()) {
        return Result<FileStatus>::err(ErrorCode::INVALID_ARGUMENT,
                                       "The file is not open");
    }
    struct stat st {};
    if (::fstat(impl_->fd, &st) != 0) {
        return Result<FileStatus>::err(ioFailure("Cannot read file properties", errno));
    }
    return Result<FileStatus>::ok(statusFromStat(st, true));
}

std::intptr_t File::nativeHandle() const noexcept {
    return isOpen() ? static_cast<std::intptr_t>(impl_->fd) : -1;
}

struct Device::Impl {
    int fd = -1;

    ~Impl() {
        if (fd >= 0) {
            ::close(fd);
        }
    }
};

Device::Device() : impl_(std::make_unique<Impl>()) {}
Device::~Device() = default;
Device::Device(Device&&) noexcept = default;
Device& Device::operator=(Device&&) noexcept = default;

Result<Device> Device::open(const std::string& path, bool readOnly) {
    auto opened = linux::openDevice(path, readOnly);
    if (opened.isError()) {
        return Result<Device>::err(opened.error());
    }
    Device device;
    device.impl_->fd = opened.value();
    return Result<Device>::ok(std::move(device));
}

bool Device::isOpen() const noexcept {
    return impl_ && impl_->fd >= 0;
}

void Device::close() noexcept {
    if (!impl_ || impl_->fd < 0) {
        return;
    }
    ::close(impl_->fd);
    impl_->fd = -1;
}

Result<size_t> Device::read(void* out, size_t length) {
    if (!isOpen()) {
        return Result<size_t>::err(ErrorCode::INVALID_ARGUMENT,
                                   "The device is not open");
    }
    for (;;) {
        const ssize_t got = ::read(impl_->fd, out, length);
        if (got < 0) {
            if (errno == EINTR) continue;
            return Result<size_t>::err(ioFailure("Read failed", errno));
        }
        return Result<size_t>::ok(static_cast<size_t>(got));
    }
}

Result<size_t> Device::readAt(uint64_t offset, void* out, size_t length) {
    if (!isOpen()) {
        return Result<size_t>::err(ErrorCode::INVALID_ARGUMENT,
                                   "The device is not open");
    }
    if (!offsetFits(offset)) {
        return Result<size_t>::err(ErrorCode::INVALID_ARGUMENT,
                                   "Read offset is outside the supported range");
    }
    for (;;) {
        const ssize_t got = ::pread(impl_->fd, out, length,
                                    static_cast<off_t>(offset));
        if (got < 0) {
            if (errno == EINTR) continue;
            return Result<size_t>::err(ioFailure("Read failed", errno));
        }
        return Result<size_t>::ok(static_cast<size_t>(got));
    }
}

Result<size_t> Device::write(const void* data, size_t length) {
    if (!isOpen()) {
        return Result<size_t>::err(ErrorCode::INVALID_ARGUMENT,
                                   "The device is not open");
    }
    for (;;) {
        const ssize_t put = ::write(impl_->fd, data, length);
        if (put < 0) {
            if (errno == EINTR) continue;
            return Result<size_t>::err(ioFailure("Write failed", errno));
        }
        return Result<size_t>::ok(static_cast<size_t>(put));
    }
}

Result<size_t> Device::writeAt(uint64_t offset, const void* data, size_t length) {
    if (!isOpen()) {
        return Result<size_t>::err(ErrorCode::INVALID_ARGUMENT,
                                   "The device is not open");
    }
    if (!offsetFits(offset)) {
        return Result<size_t>::err(ErrorCode::INVALID_ARGUMENT,
                                   "Write offset is outside the supported range");
    }
    for (;;) {
        const ssize_t put = ::pwrite(impl_->fd, data, length,
                                     static_cast<off_t>(offset));
        if (put < 0) {
            if (errno == EINTR) continue;
            return Result<size_t>::err(ioFailure("Write failed", errno));
        }
        return Result<size_t>::ok(static_cast<size_t>(put));
    }
}

Result<void> Device::seek(uint64_t offset) {
    if (!isOpen()) {
        return Result<void>::err(ErrorCode::INVALID_ARGUMENT,
                                 "The device is not open");
    }
    if (!offsetFits(offset)) {
        return Result<void>::err(ErrorCode::INVALID_ARGUMENT,
                                 "Seek offset is outside the supported range");
    }
    if (::lseek(impl_->fd, static_cast<off_t>(offset), SEEK_SET) < 0) {
        return Result<void>::err(ioFailure("Seek failed", errno));
    }
    return Result<void>::success();
}

Result<void> Device::sync() {
    if (!isOpen()) {
        return Result<void>::err(ErrorCode::INVALID_ARGUMENT,
                                 "The device is not open");
    }
    if (::fsync(impl_->fd) < 0) {
        return Result<void>::err(ioFailure("Flush failed", errno));
    }
    return Result<void>::success();
}

Result<uint64_t> Device::size() const {
    return isOpen() ? linux::getBlockDeviceSize(impl_->fd)
                    : Result<uint64_t>::err(ErrorCode::INVALID_ARGUMENT,
                                            "The device is not open");
}

Result<uint32_t> Device::logicalBlockSize() const {
    return isOpen() ? linux::getLogicalBlockSize(impl_->fd)
                    : Result<uint32_t>::err(ErrorCode::INVALID_ARGUMENT,
                                            "The device is not open");
}

Result<uint32_t> Device::physicalBlockSize() const {
    return isOpen() ? linux::getPhysicalBlockSize(impl_->fd)
                    : Result<uint32_t>::err(ErrorCode::INVALID_ARGUMENT,
                                            "The device is not open");
}

Result<bool> Device::isRotational() const {
    return isOpen() ? linux::isRotational(impl_->fd)
                    : Result<bool>::err(ErrorCode::INVALID_ARGUMENT,
                                        "The device is not open");
}

Result<bool> Device::isReadOnly() const {
    return isOpen() ? linux::isReadOnly(impl_->fd)
                    : Result<bool>::err(ErrorCode::INVALID_ARGUMENT,
                                        "The device is not open");
}

bool Device::isWritable() const {
    return isOpen() && linux::descriptorIsWritable(impl_->fd);
}

Result<FileStatus> Device::status() const {
    if (!isOpen()) {
        return Result<FileStatus>::err(ErrorCode::INVALID_ARGUMENT,
                                       "The device is not open");
    }
    struct stat st {};
    if (::fstat(impl_->fd, &st) != 0) {
        return Result<FileStatus>::err(ioFailure("Cannot read device properties", errno));
    }
    return Result<FileStatus>::ok(statusFromStat(st, true));
}

std::intptr_t Device::nativeHandle() const noexcept {
    return isOpen() ? static_cast<std::intptr_t>(impl_->fd) : -1;
}

Result<FileStatus> statusOfPath(const std::string& path, bool followSymlinks) {
    struct stat st {};
    const int result = followSymlinks ? ::stat(path.c_str(), &st)
                                      : ::lstat(path.c_str(), &st);
    if (result != 0) {
        return Result<FileStatus>::err(
            SanitizerError::fromErrno(errno, "Cannot stat " + path));
    }
    return Result<FileStatus>::ok(statusFromStat(st, true));
}

Result<void> removeFile(const std::string& path) {
    if (::unlink(path.c_str()) != 0) {
        return Result<void>::err(
            SanitizerError::fromErrno(errno, "Cannot remove " + path));
    }
    return Result<void>::success();
}

Result<void> renameFile(const std::string& from, const std::string& to) {
    if (::rename(from.c_str(), to.c_str()) != 0) {
        return Result<void>::err(
            SanitizerError::fromErrno(errno, "Cannot replace " + to));
    }
    return Result<void>::success();
}

Result<void> linkFile(const std::string& from, const std::string& to) {
    if (::link(from.c_str(), to.c_str()) != 0) {
        const int saved = errno;
        std::string action;
        if (saved == EEXIST) {
            action = "The file already exists. Re-run with --force to replace it";
        } else if (saved == ELOOP) {
            action = "Refusing to write through a symbolic link";
        }
        auto failure = SanitizerError::fromErrno(saved, "Cannot create " + to);
        return Result<void>::err(failure.code(), failure.what(), action);
    }
    return Result<void>::success();
}

Result<void> syncDirectory(const std::string& path) {
    auto opened = File::openDirectory(path);
    if (opened.isError()) {
        return Result<void>::err(opened.error());
    }
    return opened.value().sync();
}

Result<void> syncFilesystem(const std::string& path) {
    auto opened = File::openDirectory(path);
    if (opened.isError()) {
        return Result<void>::err(opened.error());
    }
    if (::syncfs(static_cast<int>(opened.value().nativeHandle())) != 0) {
        return Result<void>::err(
            SanitizerError::fromErrno(errno, "Cannot flush " + path));
    }
    return Result<void>::success();
}

bool directoryIsWritable(const std::string& path) {
    return ::access(path.c_str(), W_OK) == 0;
}

std::string ReadOnlyStatus::diagnostic() const {
    if (established) {
        return readOnly ? "the device reports itself read-only"
                        : "the device reports itself writable";
    }
    std::string out = "the read-only state could not be established";
    if (!openError.empty()) {
        out += "; opening the device node failed: " + openError;
    }
    if (!deviceQueryError.empty()) {
        out += "; the device query failed: " + deviceQueryError;
    }
    if (!attributeError.empty()) {
        out += "; the device attribute was unavailable: " + attributeError;
    }
    return out;
}

ReadOnlyStatus deviceReadOnlyStatus(const std::string& devicePath) {
    return linux::deviceReadOnlyStatus(devicePath);
}

Result<bool> canOpenForWrite(const std::string& path) {
    return linux::canOpenForWrite(path);
}

bool descriptorIsWritable(const Device& device) {
    return linux::descriptorIsWritable(
        static_cast<int>(device.nativeHandle()));
}

bool deviceContains(const std::string& parent, const std::string& child) {
    return linux::deviceContains(parent, child);
}

bool looksLikePartition(const std::string& devicePath) {
    return linux::looksLikePartition(devicePath);
}

std::string containingWholeDisk(const std::string& devicePath) {
    return linux::containingWholeDisk(devicePath);
}

PlatformValue<std::vector<std::string>> getMountPoints(
    const std::string& devicePath) {
    return linux::getMountPoints(devicePath);
}

std::string filesystemTypeOf(const std::string& path) {
    return linux::filesystemTypeOf(path);
}

PlatformValue<bool> isMounted(const std::string& devicePath) {
    return linux::isMounted(devicePath);
}

PlatformValue<bool> isSystemDisk(const std::string& devicePath) {
    return linux::isSystemDisk(devicePath);
}

PlatformValue<bool> isBootDisk(const std::string& devicePath) {
    return linux::isBootDisk(devicePath);
}

std::vector<std::string> resolveToPhysicalDevices(const std::string& devicePath) {
    return linux::resolveToPhysicalDevices(devicePath);
}

PlatformValue<std::string> getRootDevice() {
    return linux::getRootDevice();
}

PlatformValue<std::string> getBootDevice() {
    return linux::getBootDevice();
}

PlatformValue<std::vector<std::string>> getActiveSwapDevices() {
    return linux::getActiveSwapDevices();
}

uint32_t effectiveUserId() {
    return static_cast<uint32_t>(::geteuid());
}

uint32_t processId() {
    return static_cast<uint32_t>(::getpid());
}

std::string userNameForId(uint32_t uid) {
    const struct passwd* entry = ::getpwuid(static_cast<uid_t>(uid));
    if (entry != nullptr && entry->pw_name != nullptr && entry->pw_name[0] != '\0') {
        return entry->pw_name;
    }
    return "uid:" + std::to_string(uid);
}

uint32_t userIdForName(const std::string& name) {
    if (name.empty()) {
        return 0;
    }
    const struct passwd* entry = ::getpwnam(name.c_str());
    return entry == nullptr ? 0 : static_cast<uint32_t>(entry->pw_uid);
}

bool standardInputIsTerminal() {
    return ::isatty(STDIN_FILENO) == 1;
}

bool standardOutputIsTerminal() {
    return ::isatty(STDOUT_FILENO) == 1;
}

size_t standardOutputWidth() {
    struct winsize size {};
    if (::ioctl(STDOUT_FILENO, TIOCGWINSZ, &size) == 0 && size.ws_col > 0) {
        return static_cast<size_t>(size.ws_col);
    }
    return 0;
}

void writeStandardOutput(const std::string& text) {
    writeStandardOutput(text.data(), text.size());
}

void writeStandardOutput(const char* data, size_t length) {
    size_t written = 0;
    while (written < length) {
        const ssize_t put = ::write(STDOUT_FILENO, data + written,
                                    length - written);
        if (put < 0) {
            if (errno == EINTR) continue;
            return;
        }
        if (put == 0) return;
        written += static_cast<size_t>(put);
    }
}

PlatformValue<bool> isDeviceMapperInUse(const std::string& devicePath) {
    return linux::isDeviceMapperInUse(devicePath);
}

PlatformValue<bool> isLvmInUse(const std::string& devicePath) {
    return linux::isLvmInUse(devicePath);
}

PlatformValue<bool> isRaidInUse(const std::string& devicePath) {
    return linux::isRaidInUse(devicePath);
}

FileUse findFileUse(uint64_t deviceNumber, uint64_t inodeNumber,
                    const std::string& pathForMappingCheck) {
    return linux::findFileUse(deviceNumber, inodeNumber, pathForMappingCheck);
}

PlatformValue<bool> isOnReadOnlyMount(const std::string& path) {
    return linux::isOnReadOnlyMount(path);
}

Result<std::vector<PartitionInfo>> readPartitions(const std::string& devicePath) {
    return linux::readPartitions(devicePath);
}

Result<std::vector<FilesystemInfo>> readFilesystems(const std::string& devicePath) {
    return linux::readFilesystems(devicePath);
}

std::string deviceLocator(const std::string& devicePath) {
    return linux::findSysfsPath(devicePath);
}

Result<std::string> readDeviceAttribute(const std::string& locator,
                                        const std::string& attribute) {
    return linux::readSysfsAttribute(locator, attribute);
}

Result<uint64_t> readDeviceAttributeUint64(const std::string& locator,
                                           const std::string& attribute) {
    return linux::readSysfsUint64(locator, attribute);
}

Result<uint32_t> readDeviceAttributeUint32(const std::string& locator,
                                           const std::string& attribute) {
    return linux::readSysfsUint32(locator, attribute);
}

Result<bool> readDeviceAttributeBool(const std::string& locator,
                                     const std::string& attribute) {
    return linux::readSysfsBool(locator, attribute);
}

bool findUsbController(const std::string& resolvedDeviceLocator,
                       std::string& usbNodeOut) {
    return linux::findUsbAncestor(resolvedDeviceLocator, usbNodeOut);
}

Result<UsbBridgeProbe> probeUsbBridge(const std::string& devicePath) {
    return linux::probeUsbBridge(devicePath);
}

std::string usbBridgeVerdictToString(UsbBridgeVerdict verdict) {
    return linux::usbBridgeVerdictToString(verdict);
}

std::string trimDeviceString(const char* raw, std::size_t length) {
    return linux::trimDeviceString(raw, length);
}

Result<DeviceIdentity> readDeviceIdentity(const Device& device,
                                          TransportType transport) {
    return linux::readDeviceIdentity(
        static_cast<int>(device.nativeHandle()), transport);
}

Result<std::string> getDeviceModel(const Device& device, TransportType transport) {
    return linux::getDeviceModel(
        static_cast<int>(device.nativeHandle()), transport);
}

Result<std::string> getDeviceSerial(const Device& device, TransportType transport) {
    return linux::getDeviceSerial(
        static_cast<int>(device.nativeHandle()), transport);
}

Result<std::string> getDeviceFirmware(const Device& device, TransportType transport) {
    return linux::getDeviceFirmware(
        static_cast<int>(device.nativeHandle()), transport);
}

Result<uint64_t> getBlockDeviceSize(const Device& device) {
    return linux::getBlockDeviceSize(static_cast<int>(device.nativeHandle()));
}

Result<uint32_t> getLogicalBlockSize(const Device& device) {
    return linux::getLogicalBlockSize(static_cast<int>(device.nativeHandle()));
}

Result<uint32_t> getPhysicalBlockSize(const Device& device) {
    return linux::getPhysicalBlockSize(static_cast<int>(device.nativeHandle()));
}

Result<bool> isRotational(const Device& device) {
    return linux::isRotational(static_cast<int>(device.nativeHandle()));
}

Result<bool> isReadOnly(const Device& device) {
    return linux::isReadOnly(static_cast<int>(device.nativeHandle()));
}

Result<NvmeIdentifyController> nvmeIdentifyController(const Device& device) {
    return linux::nvmeIdentifyController(
        static_cast<int>(device.nativeHandle()));
}

Result<NvmeIdentifyNamespace> nvmeIdentifyNamespace(const Device& device,
                                                     uint32_t nsid) {
    return linux::nvmeIdentifyNamespace(
        static_cast<int>(device.nativeHandle()), nsid);
}

Result<uint32_t> nvmeIdentifyNamespaceForDevice(const Device& device) {
    return linux::nvmeIdentifyNamespaceForDevice(
        static_cast<int>(device.nativeHandle()));
}

Result<NvmeSanitizeCapabilities> nvmeGetSanitizeCapabilities(const Device& device) {
    return linux::nvmeGetSanitizeCapabilities(
        static_cast<int>(device.nativeHandle()));
}

Result<std::vector<uint8_t>> nvmeGetSupportedSanitizeActions(const Device& device) {
    return linux::nvmeGetSupportedSanitizeActions(
        static_cast<int>(device.nativeHandle()));
}

Result<void> nvmeSanitize(const Device& device, uint32_t nsid, uint8_t action,
                          uint8_t overwritePassCount) {
    return linux::nvmeSanitize(
        static_cast<int>(device.nativeHandle()), nsid, action,
        overwritePassCount);
}

Result<NvmeSanitizeStatus> nvmeSanitizeStatus(const Device& device,
                                               uint32_t nsid) {
    return linux::nvmeSanitizeStatus(
        static_cast<int>(device.nativeHandle()), nsid);
}

Result<bool> ataSecurityEnabled(const Device& device) {
    return linux::ataSecurityEnabled(static_cast<int>(device.nativeHandle()));
}

Result<bool> ataSecurityFrozen(const Device& device) {
    return linux::ataSecurityFrozen(static_cast<int>(device.nativeHandle()));
}

Result<bool> ataSecuritySupported(const Device& device) {
    return linux::ataSecuritySupported(static_cast<int>(device.nativeHandle()));
}

Result<bool> ataEnhancedEraseSupported(const Device& device) {
    return linux::ataEnhancedEraseSupported(
        static_cast<int>(device.nativeHandle()));
}

Result<bool> ataSecurityEraseSupportedInThisBuild() {
    return linux::ataSecurityEraseSupportedInThisBuild();
}

Result<void> ataSecurityErasePrepare(const Device& device,
                                     const std::string& password) {
    return linux::ataSecurityErasePrepare(
        static_cast<int>(device.nativeHandle()), password);
}

Result<void> ataSecurityEraseUnit(const Device& device,
                                  const std::string& password, bool enhanced) {
    return linux::ataSecurityEraseUnit(
        static_cast<int>(device.nativeHandle()), password, enhanced);
}

Result<void> ataSanitize(const Device& device, uint8_t action,
                         uint16_t overwritePassCount) {
    return linux::ataSanitize(
        static_cast<int>(device.nativeHandle()), action, overwritePassCount);
}

Result<uint16_t> ataSanitizeStatus(const Device& device) {
    return linux::ataSanitizeStatus(
        static_cast<int>(device.nativeHandle()));
}

} // namespace ledgerase::platform
