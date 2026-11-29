#pragma once

#include "ledgerase/types.hpp"
#include "ledgerase/error.hpp"
#include <cstddef>
#include <cstdint>
#include <memory>
#include <string>
#include <vector>

namespace ledgerase::platform {

// ---------------------------------------------------------------------------
// NVMe protocol definitions
//
// These are defined by the NVMe Base Specification, not by an operating
// system. They live in the platform interface because the command encodings,
// capability bits and identity layouts are the same wherever the backend runs.
// ---------------------------------------------------------------------------
constexpr uint8_t NVME_ADMIN_IDENTIFY = 0x06;
constexpr uint8_t NVME_ADMIN_GET_LOG_PAGE = 0x02;
constexpr uint8_t NVME_ADMIN_SANITIZE = 0x84;

constexpr uint32_t SANITIZE_SANACT_MASK = 0x07;
constexpr uint32_t SANITIZE_AUSE_BIT = 1u << 3;
constexpr uint32_t SANITIZE_OWPASS_MASK = 0x0F;
constexpr int SANITIZE_OWPASS_SHIFT = 4;
constexpr uint8_t SANITIZE_OWPASS_MIN = 1;
constexpr uint8_t SANITIZE_OWPASS_MAX = 15;

constexpr uint32_t GLPL_NUMDL_SHIFT = 16;
constexpr uint32_t GLPL_NUMDU_MASK = 0xFFFF;
constexpr uint32_t GLPL_LSI_SHIFT = 16;

constexpr uint8_t SANITIZE_BLOCK_ERASE = 0x01;
constexpr uint8_t SANITIZE_CRYPTO_ERASE = 0x02;
constexpr uint8_t SANITIZE_OVERWRITE = 0x03;

constexpr uint16_t NVME_LID_SANITIZE_STATUS = 0x0081;
constexpr uint16_t SANITIZE_STATUS_NOT_STARTED = 0x0000;
constexpr uint16_t SANITIZE_STATUS_IN_PROGRESS = 0x0001;
constexpr uint16_t SANITIZE_STATUS_COMPLETED = 0x0002;
constexpr uint16_t SANITIZE_STATUS_FAILED = 0x000F;
constexpr uint16_t SANITIZE_PROGRESS_NONE = 0xFFFF;

// Identify Controller (CNS 0x01). The field offsets mirror the kernel's
// nvme_id_ctrl and are pinned below because capability decisions are read from
// OACS and SANICAP at fixed bytes.
struct NvmeIdentifyController {
    uint16_t vid = 0;
    uint16_t ssvid = 0;
    char sn[20] = {0};         // offset 4
    char mn[40] = {0};         // offset 24
    char fr[8] = {0};          // offset 64
    uint8_t rab = 0;           // offset 72
    uint8_t ieee[3] = {0};     // offset 73
    uint8_t cmic = 0;          // offset 76
    uint8_t mdts = 0;          // offset 77
    uint16_t cntlid = 0;       // offset 78
    uint32_t ver = 0;          // offset 80
    uint32_t rtd3r = 0;        // offset 84
    uint32_t rtd3e = 0;        // offset 88
    uint32_t oaes = 0;         // offset 92
    uint32_t ctratt = 0;       // offset 96
    uint16_t rrls = 0;         // offset 100
    uint8_t rsvd102[9] = {0};  // offset 102
    uint8_t cntrltype = 0;     // offset 111
    uint8_t fguid[16] = {0};   // offset 112
    uint16_t crdt1 = 0;        // offset 128
    uint16_t crdt2 = 0;        // offset 130
    uint16_t crdt3 = 0;        // offset 132
    uint8_t rsvd134[122] = {0};// offset 134
    uint16_t oacs = 0;         // offset 256
    uint8_t acl = 0;           // offset 258
    uint8_t aerl = 0;
    uint8_t frmw = 0;
    uint8_t lpa = 0;
    uint8_t elpe = 0;
    uint8_t npss = 0;
    uint8_t avscc = 0;
    uint8_t apsta = 0;
    uint16_t wctemp = 0;
    uint16_t cctemp = 0;
    uint16_t mtfa = 0;
    uint32_t hmpre = 0;
    uint32_t hmmin = 0;
    uint8_t tnvmcap[16] = {0};
    uint8_t unvmcap[16] = {0};
    uint32_t rpmbs = 0;
    uint16_t edstt = 0;
    uint8_t dsto = 0;
    uint8_t fwug = 0;
    uint16_t kas = 0;
    uint16_t hctma = 0;
    uint16_t mntmt = 0;
    uint16_t mxtmt = 0;
    uint32_t sanicap = 0;      // offset 328
    uint32_t hmminds = 0;
    uint16_t hmmaxd = 0;
    uint16_t nvmsetidmax = 0;
    uint16_t endgidmax = 0;
    uint8_t anatt = 0;
    uint8_t anacap = 0;
    uint32_t anagrpmax = 0;
    uint32_t nanagrpid = 0;
    uint8_t rsvd352[160] = {0};
    uint8_t sqes = 0;
    uint8_t cqes = 0;
    uint16_t maxcmd = 0;
    uint32_t nn = 0;
    uint16_t oncs = 0;
    uint16_t fuses = 0;
    uint8_t fna = 0;
    uint8_t vwc = 0;
    uint16_t awun = 0;
    uint16_t awupf = 0;
    uint8_t nvscc = 0;
    uint8_t nwpc = 0;
    uint16_t acwu = 0;
    uint8_t rsvd534[2] = {0};
    uint32_t sgls = 0;
    uint32_t mnan = 0;
    uint8_t rsvd544[224] = {0};
    char subnqn[256] = {0};
};

static_assert(offsetof(NvmeIdentifyController, sn) == 4, "NVMe SN must be at byte 4");
static_assert(offsetof(NvmeIdentifyController, mn) == 24, "NVMe MN must be at byte 24");
static_assert(offsetof(NvmeIdentifyController, fr) == 64, "NVMe FR must be at byte 64");
static_assert(offsetof(NvmeIdentifyController, cntrltype) == 111, "NVMe CNTRLTYPE must be at byte 111");
static_assert(offsetof(NvmeIdentifyController, crdt1) == 128, "NVMe CRDT1 must be at byte 128");
static_assert(offsetof(NvmeIdentifyController, oacs) == 256, "NVMe OACS must be at byte 256");
static_assert(offsetof(NvmeIdentifyController, acl) == 258, "NVMe ACL must be at byte 258");
static_assert(offsetof(NvmeIdentifyController, wctemp) == 266, "NVMe WCTEMP must be at byte 266");
static_assert(offsetof(NvmeIdentifyController, sanicap) == 328, "NVMe SANICAP must be at byte 328");
static_assert(offsetof(NvmeIdentifyController, nvmsetidmax) == 338, "NVMe NVMSETIDMAX must be at byte 338");
static_assert(offsetof(NvmeIdentifyController, sqes) == 512, "NVMe SQES must be at byte 512");
static_assert(offsetof(NvmeIdentifyController, nn) == 516, "NVMe NN must be at byte 516");
static_assert(offsetof(NvmeIdentifyController, oncs) == 520, "NVMe ONCS must be at byte 520");
static_assert(offsetof(NvmeIdentifyController, sgls) == 536, "NVMe SGLS must be at byte 536");
static_assert(offsetof(NvmeIdentifyController, subnqn) == 768, "NVMe SUBNQN must be at byte 768");

constexpr uint16_t NVME_OACS_SANITIZE = 1u << 13;
constexpr uint32_t NVME_SANICAP_BLOCK_ERASE = 1u << 0;
constexpr uint32_t NVME_SANICAP_CRYPTO_ERASE = 1u << 1;
constexpr uint32_t NVME_SANICAP_OVERWRITE = 1u << 2;
constexpr uint32_t NVME_SANICAP_MAX_ACTIONS_MASK = 0xF8;
constexpr int NVME_SANICAP_MAX_ACTIONS_SHIFT = 3;

struct NvmeLbaFormat {
    uint16_t ms = 0;
    uint8_t ds = 0;
    uint8_t rp = 0;
};
static_assert(sizeof(NvmeLbaFormat) == 4, "nvme_lbaf is exactly 4 bytes");

struct NvmeIdentifyNamespace {
    uint64_t nsze = 0;
    uint64_t ncap = 0;
    uint64_t nuse = 0;
    uint8_t nsfeat = 0;
    uint8_t nlbaf = 0;
    uint8_t flbas = 0;
    uint8_t mc = 0;
    uint8_t dpc = 0;
    uint8_t dps = 0;
    uint8_t nmic = 0;
    uint8_t rescap = 0;
    uint8_t fpi = 0;
    uint8_t dlfeat = 0;
    uint16_t nawun = 0;
    uint16_t nawupf = 0;
    uint16_t nacwu = 0;
    uint16_t nabsn = 0;
    uint16_t nabo = 0;
    uint16_t nabspf = 0;
    uint16_t noiob = 0;
    uint8_t nvmcap[16] = {0};
    uint16_t npwg = 0;
    uint16_t npwa = 0;
    uint16_t npdg = 0;
    uint16_t npda = 0;
    uint16_t nows = 0;
    uint8_t rsvd74[18] = {0};
    uint32_t anagrpid = 0;
    uint8_t rsvd96[3] = {0};
    uint8_t nsattr = 0;
    uint16_t nvmsetid = 0;
    uint16_t endgid = 0;
    uint8_t nguid[16] = {0};
    uint8_t eui64[8] = {0};
    NvmeLbaFormat lbaf[64];
    uint8_t vs[3712] = {0};
};

static_assert(offsetof(NvmeIdentifyNamespace, nlbaf) == 25, "NVMe NLBAF must be at byte 25");
static_assert(offsetof(NvmeIdentifyNamespace, nguid) == 104, "NVMe NGUID must be at byte 104");
static_assert(offsetof(NvmeIdentifyNamespace, eui64) == 120, "NVMe EUI64 must be at byte 120");
static_assert(offsetof(NvmeIdentifyNamespace, lbaf) == 128, "NVMe LBAF must be at byte 128");

struct NvmeSanitizeCapabilities {
    bool supported = false;
    bool blockErase = false;
    bool cryptoErase = false;
    bool overwrite = false;
    uint32_t maxSanitizeActions = 0;
    std::vector<uint8_t> supportedActions;
};

enum class NvmeSanitizeState : uint16_t {
    NOT_STARTED   = 0x0,
    IN_PROGRESS   = 0x1,
    COMPLETED     = 0x2,
    FAILED        = 0xF,
    UNKNOWN       = 0xFFFF
};

struct NvmeSanitizeStatus {
    NvmeSanitizeState state = NvmeSanitizeState::UNKNOWN;
    bool progressValid = false;
    uint16_t progressPercent = 0;
};

// ---------------------------------------------------------------------------
// USB mass storage
// ---------------------------------------------------------------------------
enum class UsbBridgeVerdict {
    PASSTHROUGH_PRESENT,
    PASSTHROUGH_VERIFIED,
    PASSTHROUGH_ABSENT,
    PASSTHROUGH_UNRELIABLE
};

std::string usbBridgeVerdictToString(UsbBridgeVerdict verdict);

struct UsbBridgeProbe {
    UsbBridgeVerdict verdict = UsbBridgeVerdict::PASSTHROUGH_UNRELIABLE;
    std::string detail;
    bool commandsSilentlyDropped = false;
    std::string usbDeviceNode;
    std::string vendorId;
    std::string productId;
    std::string productName;
};

// Locates the USB controller or interface behind a device, when one exists.
bool findUsbController(const std::string& resolvedDeviceLocator,
                       std::string& usbNodeOut);

Result<UsbBridgeProbe> probeUsbBridge(const std::string& devicePath);

// ---------------------------------------------------------------------------
// Safety queries
// ---------------------------------------------------------------------------

// A query that can establish a value, or fail to. `established == false` is an
// explicit UNKNOWN state, not a false answer. Safety checks must treat it as a
// refusal rather than as the value being false or empty.
template <typename T>
struct PlatformValue {
    bool established = false;
    T value = {};
    std::string detail;
};

// ---------------------------------------------------------------------------
// Path and handle abstractions
// ---------------------------------------------------------------------------

struct FileStatus {
    bool exists = false;
    bool regularFile = false;
    bool directory = false;
    bool blockDevice = false;
    bool characterDevice = false;
    bool symbolicLink = false;
    uint64_t size = 0;
    uint64_t deviceNumber = 0;
    uint64_t inodeNumber = 0;
    uint32_t linkCount = 0;
    uint32_t ownerUid = 0;
    uint32_t mode = 0;
};

Result<FileStatus> statusOfPath(const std::string& path, bool followSymlinks = true);

// Path mutations used by atomic evidence writes. linkFile refuses to replace an
// existing destination; renameFile replaces it. syncDirectory persists a
// directory entry, while syncFilesystem flushes the filesystem containing path.
Result<void> removeFile(const std::string& path);
Result<void> renameFile(const std::string& from, const std::string& to);
Result<void> linkFile(const std::string& from, const std::string& to);
Result<void> syncDirectory(const std::string& path);
Result<void> syncFilesystem(const std::string& path);
bool directoryIsWritable(const std::string& path);

// Owns a native file descriptor or handle. The native value is deliberately
// opaque outside the backend; callers use the operations below.
class File {
public:
    File();
    ~File();
    File(File&&) noexcept;
    File& operator=(File&&) noexcept;
    File(const File&) = delete;
    File& operator=(const File&) = delete;

    static Result<File> open(const std::string& path, bool readOnly = true,
                             bool noFollow = false);
    static Result<File> createExclusive(const std::string& path,
                                        uint32_t mode = 0600);
    static Result<File> openDirectory(const std::string& path);

    bool isOpen() const noexcept;
    void close() noexcept;

    Result<size_t> read(void* out, size_t length);
    Result<size_t> readAt(uint64_t offset, void* out, size_t length);
    Result<size_t> write(const void* data, size_t length);
    Result<size_t> writeAt(uint64_t offset, const void* data, size_t length);
    Result<void> seek(uint64_t offset);
    Result<void> sync();
    Result<FileStatus> status() const;

    std::intptr_t nativeHandle() const noexcept;

private:
    struct Impl;
    std::unique_ptr<Impl> impl_;
};

// Owns an opened device or disk image. The read-only flag is enforced by the
// backend's open flags; write attempts on a read-only handle fail explicitly.
class Device {
public:
    Device();
    ~Device();
    Device(Device&&) noexcept;
    Device& operator=(Device&&) noexcept;
    Device(const Device&) = delete;
    Device& operator=(const Device&) = delete;

    static Result<Device> open(const std::string& path, bool readOnly = true);

    bool isOpen() const noexcept;
    void close() noexcept;

    Result<size_t> read(void* out, size_t length);
    Result<size_t> readAt(uint64_t offset, void* out, size_t length);
    Result<size_t> write(const void* data, size_t length);
    Result<size_t> writeAt(uint64_t offset, const void* data, size_t length);
    Result<void> seek(uint64_t offset);
    Result<void> sync();

    Result<uint64_t> size() const;
    Result<uint32_t> logicalBlockSize() const;
    Result<uint32_t> physicalBlockSize() const;
    Result<bool> isRotational() const;
    Result<bool> isReadOnly() const;
    bool isWritable() const;
    Result<FileStatus> status() const;

    std::intptr_t nativeHandle() const noexcept;

private:
    struct Impl;
    std::unique_ptr<Impl> impl_;
};

// ---------------------------------------------------------------------------
// Read-only determination
// ---------------------------------------------------------------------------

enum class ReadOnlySource {
    DEVICE_QUERY,      // a query against an opened descriptor
    DEVICE_ATTRIBUTE,  // a kernel-published device attribute
    REGULAR_FILE,      // a disk image, answered by writability
    UNDETERMINED
};

struct ReadOnlyStatus {
    bool established = false;
    bool readOnly = false;
    ReadOnlySource source = ReadOnlySource::UNDETERMINED;

    std::string openError;
    std::string deviceQueryError;
    std::string attributeError;

    std::string diagnostic() const;
};

ReadOnlyStatus deviceReadOnlyStatus(const std::string& devicePath);
Result<bool> canOpenForWrite(const std::string& path);
bool descriptorIsWritable(const Device& device);

// ---------------------------------------------------------------------------
// Device identity and hardware commands
// ---------------------------------------------------------------------------

std::string trimDeviceString(const char* raw, std::size_t length);

struct DeviceIdentity {
    std::string model;
    std::string serial;
    std::string firmware;
    std::string source;
};

Result<DeviceIdentity> readDeviceIdentity(const Device& device,
                                          TransportType transport = TransportType::UNKNOWN);
Result<std::string> getDeviceModel(const Device& device,
                                   TransportType transport = TransportType::UNKNOWN);
Result<std::string> getDeviceSerial(const Device& device,
                                    TransportType transport = TransportType::UNKNOWN);
Result<std::string> getDeviceFirmware(const Device& device,
                                      TransportType transport = TransportType::UNKNOWN);

Result<uint64_t> getBlockDeviceSize(const Device& device);
Result<uint32_t> getLogicalBlockSize(const Device& device);
Result<uint32_t> getPhysicalBlockSize(const Device& device);
Result<bool> isRotational(const Device& device);
Result<bool> isReadOnly(const Device& device);

Result<NvmeIdentifyController> nvmeIdentifyController(const Device& device);
Result<NvmeIdentifyNamespace> nvmeIdentifyNamespace(const Device& device, uint32_t nsid);
Result<uint32_t> nvmeIdentifyNamespaceForDevice(const Device& device);
Result<NvmeSanitizeCapabilities> nvmeGetSanitizeCapabilities(const Device& device);
Result<std::vector<uint8_t>> nvmeGetSupportedSanitizeActions(const Device& device);
Result<void> nvmeSanitize(const Device& device, uint32_t nsid, uint8_t action,
                          uint8_t overwritePassCount = 0);
Result<NvmeSanitizeStatus> nvmeSanitizeStatus(const Device& device, uint32_t nsid);

Result<bool> ataSecurityEnabled(const Device& device);
Result<bool> ataSecurityFrozen(const Device& device);
Result<bool> ataSecuritySupported(const Device& device);
Result<bool> ataEnhancedEraseSupported(const Device& device);
Result<bool> ataSecurityEraseSupportedInThisBuild();
Result<void> ataSecurityErasePrepare(const Device& device, const std::string& password);
Result<void> ataSecurityEraseUnit(const Device& device, const std::string& password,
                                  bool enhanced);
Result<void> ataSanitize(const Device& device, uint8_t action,
                         uint16_t overwritePassCount = 0);
Result<uint16_t> ataSanitizeStatus(const Device& device);

// ---------------------------------------------------------------------------
// Device containment and system state
// ---------------------------------------------------------------------------
bool deviceContains(const std::string& parent, const std::string& child);
bool looksLikePartition(const std::string& devicePath);
std::string containingWholeDisk(const std::string& devicePath);

PlatformValue<std::vector<std::string>> getMountPoints(const std::string& devicePath);
std::string filesystemTypeOf(const std::string& path);
PlatformValue<bool> isMounted(const std::string& devicePath);
PlatformValue<bool> isSystemDisk(const std::string& devicePath);
PlatformValue<bool> isBootDisk(const std::string& devicePath);
std::vector<std::string> resolveToPhysicalDevices(const std::string& devicePath);
PlatformValue<std::string> getRootDevice();
PlatformValue<std::string> getBootDevice();
PlatformValue<std::vector<std::string>> getActiveSwapDevices();
uint32_t effectiveUserId();
uint32_t processId();
std::string userNameForId(uint32_t uid);
uint32_t userIdForName(const std::string& name);
bool standardInputIsTerminal();
bool standardOutputIsTerminal();
size_t standardOutputWidth();
void writeStandardOutput(const std::string& text);
void writeStandardOutput(const char* data, size_t length);
PlatformValue<bool> isDeviceMapperInUse(const std::string& devicePath);
PlatformValue<bool> isLvmInUse(const std::string& devicePath);
PlatformValue<bool> isRaidInUse(const std::string& devicePath);

struct FileUse {
    bool openByAnyProcess = false;
    uint32_t pid = 0;
    std::string command;
    bool mappedAsExecutable = false;
    std::string mappedByCommand;
    uint64_t inode = 0;
    bool scanCompleted = false;
};

FileUse findFileUse(uint64_t deviceNumber, uint64_t inodeNumber,
                    const std::string& pathForMappingCheck);
PlatformValue<bool> isOnReadOnlyMount(const std::string& path);

Result<std::vector<PartitionInfo>> readPartitions(const std::string& devicePath);
Result<std::vector<FilesystemInfo>> readFilesystems(const std::string& devicePath);

// Resolves a device node to an opaque backend locator used for attribute
// reads. Empty when the device has no locator in this backend.
std::string deviceLocator(const std::string& devicePath);
Result<std::string> readDeviceAttribute(const std::string& locator,
                                        const std::string& attribute);
Result<uint64_t> readDeviceAttributeUint64(const std::string& locator,
                                           const std::string& attribute);
Result<uint32_t> readDeviceAttributeUint32(const std::string& locator,
                                           const std::string& attribute);
Result<bool> readDeviceAttributeBool(const std::string& locator,
                                     const std::string& attribute);

} // namespace ledgerase::platform
